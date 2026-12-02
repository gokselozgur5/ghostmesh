//! Peer accept loop, worker spawning, and encrypted session handling.

use super::sync::{dispatch_sync_message, LwwDigest, PeerDigests};
use super::transfer::{
    dispatch_transfer_message, CompletedHandler, CompletedStore, PeerTransferGuard,
};
use super::{
    decode_msg, lock_recover, recv_msg, send_msg, touch_lru_peer, MeshNode, NodeError, NodeMessage,
    IO_TIMEOUT, MAX_CONCURRENT_PEERS, MAX_PEER_RTTS,
};
use crate::handshake::{EncryptedStream, HandshakeError};
use ghostmesh_core::crdt::{LwwMap, OrSet};
use ghostmesh_core::identity::{PeerId, PeerIdentity};
use ghostmesh_core::transfer::TransferState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(super) type WorkerEntry = (Option<TcpStream>, JoinHandle<()>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AcceptErrorAction {
    Continue,
    Backoff,
    Break,
}

pub(super) fn classify_accept_error(err: &io::Error) -> AcceptErrorAction {
    match err.kind() {
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::TimedOut => AcceptErrorAction::Continue,
        io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory | io::ErrorKind::ResourceBusy => {
            AcceptErrorAction::Backoff
        }
        _ if cfg!(unix) && matches!(err.raw_os_error(), Some(23 | 24)) => {
            AcceptErrorAction::Backoff
        }
        _ => AcceptErrorAction::Break,
    }
}

pub(super) struct WorkerGuard {
    pub(super) id: u64,
    pub(super) slots: Arc<AtomicUsize>,
    pub(super) done: Arc<AtomicBool>,
    pub(super) workers: Arc<Mutex<HashMap<u64, WorkerEntry>>>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.slots.fetch_sub(1, Ordering::SeqCst);
        self.done.store(true, Ordering::SeqCst);
        lock_recover(&self.workers).remove(&self.id);
    }
}

#[derive(Clone)]
pub(super) struct SessionState {
    pub(super) lww_map: Arc<Mutex<LwwMap<String, String>>>,
    pub(super) or_set: Arc<Mutex<OrSet<String>>>,
    pub(super) transfer_states: Arc<Mutex<HashMap<(PeerId, String), TransferState>>>,
    pub(super) transfer_owners: Arc<Mutex<HashMap<(PeerId, String), u64>>>,
    pub(super) completed: Arc<Mutex<CompletedStore>>,
    pub(super) completed_handler: Arc<Mutex<Option<CompletedHandler>>>,
    pub(super) peer_digests: Arc<Mutex<PeerDigests>>,
    pub(super) peer_digest_order: Arc<Mutex<VecDeque<PeerId>>>,
    pub(super) shutdown: Arc<AtomicBool>,
}

#[derive(Default)]
pub(super) struct SessionPending {
    pub(super) lww_known: Option<(LwwDigest, usize)>,
    pub(super) lww_delta: Option<LwwMap<String, String>>,
    pub(super) lww_resp_bytes: usize,
    pub(super) or_set: Option<Vec<u8>>,
}

impl SessionPending {
    pub(super) fn validate_continuation(&self, msg: &NodeMessage) -> Result<(), NodeError> {
        if self.lww_known.is_some() && !matches!(msg, NodeMessage::SyncLwwRequest { .. }) {
            return Err(NodeError::Protocol(
                "expected SyncLwwRequest continuation".into(),
            ));
        }
        if self.lww_delta.is_some() && !matches!(msg, NodeMessage::SyncLwwResponse { .. }) {
            return Err(NodeError::Protocol(
                "expected SyncLwwResponse continuation".into(),
            ));
        }
        if self.or_set.is_some() && !matches!(msg, NodeMessage::SyncOrSetChunk { .. }) {
            return Err(NodeError::Protocol(
                "expected SyncOrSetChunk continuation".into(),
            ));
        }
        Ok(())
    }
}

pub(super) fn record_peer_rtt(
    rtts: &Mutex<HashMap<PeerId, u64>>,
    order: &Mutex<VecDeque<PeerId>>,
    peer: PeerId,
    rtt_ms: u64,
    max_peers: usize,
) {
    let mut map = lock_recover(rtts);
    let mut fifo = lock_recover(order);
    *touch_lru_peer(&mut map, &mut fifo, peer, max_peers) = rtt_ms;
}

impl MeshNode {
    pub(super) fn session_state(&self) -> SessionState {
        SessionState {
            lww_map: Arc::clone(&self.lww_map),
            or_set: Arc::clone(&self.or_set),
            transfer_states: Arc::clone(&self.transfer_states),
            transfer_owners: Arc::clone(&self.transfer_owners),
            completed: Arc::clone(&self.completed),
            completed_handler: Arc::clone(&self.completed_handler),
            peer_digests: Arc::clone(&self.peer_lww_digests),
            peer_digest_order: Arc::clone(&self.peer_digest_order),
            shutdown: Arc::clone(&self.shutdown),
        }
    }

    pub(super) fn start_accept_loop(&self, listener: TcpListener) -> JoinHandle<()> {
        let identity = Arc::clone(&self.identity);
        let state = self.session_state();
        let trusted_peers = Arc::clone(&self.trusted_peers);
        let active_peers = Arc::clone(&self.active_peers);
        let shutdown = Arc::clone(&self.shutdown);
        let workers = Arc::clone(&self.workers);

        std::thread::spawn(move || {
            Self::accept_loop_with(
                &shutdown,
                &active_peers,
                &workers,
                || listener.accept().map(|(s, _)| s),
                |s, g| {
                    Self::spawn_peer_worker(
                        s,
                        Arc::clone(&identity),
                        state.clone(),
                        Arc::clone(&trusted_peers),
                        g,
                    )
                },
            );
        })
    }

    pub(in crate::node) fn accept_loop_with(
        shutdown: &AtomicBool,
        active_peers: &Arc<AtomicUsize>,
        workers: &Arc<Mutex<HashMap<u64, WorkerEntry>>>,
        mut accept_next: impl FnMut() -> io::Result<TcpStream>,
        mut spawn_worker: impl FnMut(TcpStream, WorkerGuard) -> io::Result<JoinHandle<()>>,
    ) {
        let mut next_id = 0u64;
        while !shutdown.load(Ordering::SeqCst) {
            match accept_next() {
                Ok(stream) => {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    Self::dispatch_accepted_stream(
                        stream,
                        &mut next_id,
                        active_peers,
                        workers,
                        &mut spawn_worker,
                    );
                }
                Err(ref e) => match classify_accept_error(e) {
                    AcceptErrorAction::Continue => continue,
                    AcceptErrorAction::Backoff => {
                        if !shutdown.load(Ordering::SeqCst) {
                            std::thread::sleep(Duration::from_millis(15));
                        }
                    }
                    AcceptErrorAction::Break => break,
                },
            }
        }
    }

    fn dispatch_accepted_stream(
        stream: TcpStream,
        next_id: &mut u64,
        active_peers: &Arc<AtomicUsize>,
        workers: &Arc<Mutex<HashMap<u64, WorkerEntry>>>,
        spawn_worker: &mut impl FnMut(TcpStream, WorkerGuard) -> io::Result<JoinHandle<()>>,
    ) {
        if active_peers.load(Ordering::SeqCst) >= MAX_CONCURRENT_PEERS {
            return;
        }
        active_peers.fetch_add(1, Ordering::SeqCst);
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        *next_id += 1;
        let dup = stream.try_clone().ok();
        let done = Arc::new(AtomicBool::new(false));
        let guard = WorkerGuard {
            id: *next_id,
            slots: Arc::clone(active_peers),
            done: Arc::clone(&done),
            workers: Arc::clone(workers),
        };
        let Ok(h) = spawn_worker(stream, guard) else {
            std::thread::sleep(Duration::from_millis(15));
            return;
        };
        let exited = {
            let mut map = lock_recover(workers);
            if done.load(Ordering::SeqCst) {
                Some(h)
            } else {
                map.insert(*next_id, (dup, h));
                None
            }
        };
        if let Some(h) = exited {
            let _ = h.join();
        }
    }

    fn spawn_peer_worker(
        stream: TcpStream,
        identity: Arc<PeerIdentity>,
        state: SessionState,
        trusted_peers: Arc<Mutex<Option<HashSet<PeerId>>>>,
        slot_guard: WorkerGuard,
    ) -> io::Result<JoinHandle<()>> {
        let name = format!("ghostmesh-peer-{}", slot_guard.id);
        std::thread::Builder::new().name(name).spawn(move || {
            let session_id = slot_guard.id;
            let _guard = slot_guard;
            if state.shutdown.load(Ordering::SeqCst) {
                return;
            }
            let mut rng = rand_core::OsRng;
            let allowed = lock_recover(&trusted_peers).clone();
            if let Ok(mut enc) = crate::handshake::server_handshake_with_allowlist(
                stream,
                &identity,
                &mut rng,
                allowed.as_ref(),
            ) {
                if !state.shutdown.load(Ordering::SeqCst) {
                    let _ = Self::handle_peer_session(session_id, &mut enc, state);
                }
            }
        })
    }

    fn handle_peer_session(
        session_id: u64,
        enc: &mut EncryptedStream,
        state: SessionState,
    ) -> Result<(), NodeError> {
        let remote_peer = enc.remote_peer();
        let mut transfer_guard = PeerTransferGuard {
            session_id,
            peer: remote_peer,
            names: HashSet::new(),
            states: Arc::clone(&state.transfer_states),
            owners: Arc::clone(&state.transfer_owners),
        };
        let mut pending = SessionPending::default();
        while !state.shutdown.load(Ordering::SeqCst) {
            let Ok(plaintext) = enc.recv_encrypted() else {
                break;
            };
            if state.shutdown.load(Ordering::SeqCst) {
                break;
            }
            let msg = decode_msg(&plaintext)?;
            pending.validate_continuation(&msg)?;
            match msg {
                msg @ (NodeMessage::SyncLwwRequest { .. }
                | NodeMessage::SyncLwwResponse { .. }
                | NodeMessage::SyncLwwDigestRequest
                | NodeMessage::SyncLwwDigestResponse { .. }
                | NodeMessage::SyncOrSetRequest
                | NodeMessage::SyncOrSetResponse { .. }
                | NodeMessage::SyncOrSetChunk { .. }) => {
                    if dispatch_sync_message(enc, remote_peer, msg, &mut pending, &state)? {
                        return Ok(());
                    }
                }
                msg
                @ (NodeMessage::SendFileManifest { .. } | NodeMessage::SendFileChunk { .. }) => {
                    dispatch_transfer_message(
                        session_id,
                        enc,
                        remote_peer,
                        msg,
                        &mut transfer_guard,
                        (&state.completed, &state.completed_handler),
                    )?;
                }
                NodeMessage::Ping { nonce } => send_msg(enc, &NodeMessage::Pong { nonce })?,
                NodeMessage::TransferComplete { .. }
                | NodeMessage::Pong { .. }
                | NodeMessage::Ack => {}
            }
        }
        Ok(())
    }

    fn map_handshake_err(err: HandshakeError) -> NodeError {
        match err {
            HandshakeError::UntrustedPeer(id) => NodeError::UntrustedPeer(id),
            other => NodeError::Handshake(other),
        }
    }

    pub(in crate::node) fn connect_peer(
        &self,
        peer_addr: SocketAddr,
    ) -> Result<EncryptedStream, NodeError> {
        let stream = TcpStream::connect_timeout(&peer_addr, IO_TIMEOUT)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        let mut rng = rand_core::OsRng;
        let allowed = self.trusted_peers();
        crate::handshake::client_handshake_with_allowlist(
            stream,
            &self.identity,
            &mut rng,
            allowed.as_ref(),
        )
        .map_err(Self::map_handshake_err)
    }

    /// Probes `peer_addr` with an encrypted Ping/Pong, validates the nonce, and records RTT in ms.
    pub fn ping_peer(&self, peer_addr: SocketAddr) -> Result<u64, NodeError> {
        let mut enc = self.connect_peer(peer_addr)?;
        let remote_peer = enc.remote_peer();
        let nonce = rand_core::RngCore::next_u64(&mut rand_core::OsRng);
        let started = Instant::now();
        send_msg(&mut enc, &NodeMessage::Ping { nonce })?;
        let resp = recv_msg(&mut enc)?;
        let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match resp {
            NodeMessage::Pong { nonce: reply } if reply == nonce => {}
            NodeMessage::Pong { .. } => {
                return Err(NodeError::Protocol("pong nonce mismatch".into()));
            }
            _ => return Err(NodeError::Protocol("expected Pong".into())),
        }
        record_peer_rtt(
            &self.peer_rtts,
            &self.peer_rtt_order,
            remote_peer,
            rtt_ms,
            MAX_PEER_RTTS,
        );
        Ok(rtt_ms)
    }
}
