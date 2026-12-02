mod session;
mod sync;
mod transfer;

use crate::handshake::{EncryptedStream, HandshakeError};
use ghostmesh_core::crdt::{HlcTimestamp, LwwMap, OrSet};
use ghostmesh_core::identity::PeerId;
use ghostmesh_core::transfer::{ChunkManifest, TransferError};
use serde::{Deserialize, Serialize};
use std::io;
use std::time::{Duration, Instant};
use thiserror::Error;

pub const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ACTIVE_TRANSFERS: usize = 64;
pub const MAX_COMPLETED_FILES: usize = 64;
pub const MAX_COMPLETED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CONCURRENT_PEERS: usize = 64;
pub const MAX_PEER_RTTS: usize = 256;
pub const MAX_PEER_DIGEST_PEERS: usize = 256;
pub const MAX_PEER_DIGEST_KEYS: usize = 4096;
pub const MAX_LWW_ENTRIES: usize = 4096;
pub const MAX_ORSET_ENTRIES: usize = 2048;
pub const MAX_SYNC_BATCH_BYTES: usize = 1024 * 1024;
pub const ORSET_CHUNK_RAW_BYTES: usize = 256 * 1024;
pub const MAX_CRDT_SYNC_BYTES: usize = MAX_TRANSFER_BYTES as usize;
pub const MAX_WIRE_HLC_PHYSICAL_MS: u64 = u64::MAX / 2;
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("handshake error: {0}")]
    Handshake(#[from] HandshakeError),
    #[error("wire error: {0}")]
    Wire(#[from] crate::wire::WireError),
    #[error("transfer error: {0}")]
    Transfer(#[from] TransferError),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("peer capacity reached")]
    PeerCapacityReached,
    #[error("active transfer limit reached")]
    TransferCapacityReached,
    #[error("untrusted peer: {0}")]
    UntrustedPeer(PeerId),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NodeMessage {
    SyncLwwRequest {
        known: LwwDigest,
        #[serde(default)]
        has_more: bool,
    },
    SyncLwwResponse {
        delta: LwwMap<String, String>,
        #[serde(default)]
        has_more: bool,
    },
    SyncLwwDigestRequest,
    SyncLwwDigestResponse {
        known: LwwDigest,
        #[serde(default)]
        has_more: bool,
    },
    SyncOrSetRequest,
    SyncOrSetResponse {
        state: OrSet<String>,
    },
    SyncOrSetChunk {
        data: Vec<u8>,
        has_more: bool,
    },
    SendFileManifest {
        manifest: ChunkManifest,
    },
    SendFileChunk {
        file_name: String,
        chunk_index: usize,
        data: Vec<u8>,
    },
    TransferComplete {
        file_name: String,
        root_hash: [u8; 32],
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    Ack,
}

use ghostmesh_core::identity::PeerIdentity;
use ghostmesh_core::transfer::TransferState;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

type WorkerEntry = (Option<TcpStream>, JoinHandle<()>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum AcceptErrorAction {
    Continue,
    Backoff,
    Break,
}

fn classify_accept_error(err: &io::Error) -> AcceptErrorAction {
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

fn lock_recover<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShutdownPhase {
    Running,
    InProgress,
    Complete,
}

struct ShutdownCompleteGuard<'a>(&'a Mutex<ShutdownPhase>, &'a Condvar);

impl Drop for ShutdownCompleteGuard<'_> {
    fn drop(&mut self) {
        *lock_recover(self.0) = ShutdownPhase::Complete;
        self.1.notify_all();
    }
}

struct WorkerGuard {
    id: u64,
    slots: Arc<AtomicUsize>,
    done: Arc<AtomicBool>,
    workers: Arc<Mutex<HashMap<u64, WorkerEntry>>>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.slots.fetch_sub(1, Ordering::SeqCst);
        self.done.store(true, Ordering::SeqCst);
        lock_recover(&self.workers).remove(&self.id);
    }
}

struct PeerTransferGuard {
    session_id: u64,
    peer: PeerId,
    names: HashSet<String>,
    states: Arc<Mutex<HashMap<(PeerId, String), TransferState>>>,
    owners: Arc<Mutex<HashMap<(PeerId, String), u64>>>,
}

impl Drop for PeerTransferGuard {
    fn drop(&mut self) {
        if self.names.is_empty() {
            return;
        }
        let mut states = lock_recover(&self.states);
        let mut owners = lock_recover(&self.owners);
        for name in self.names.drain() {
            let key = (self.peer, name);
            if owners.get(&key).copied() == Some(self.session_id) {
                owners.remove(&key);
                states.remove(&key);
            }
        }
    }
}

/// Callback invoked synchronously before acknowledging a completed file transfer.
pub type CompletedHandler = Arc<dyn Fn(&str, &[u8]) -> Result<(), NodeError> + Send + Sync>;

#[derive(Clone)]
struct SessionState {
    lww_map: Arc<Mutex<LwwMap<String, String>>>,
    or_set: Arc<Mutex<OrSet<String>>>,
    transfer_states: Arc<Mutex<HashMap<(PeerId, String), TransferState>>>,
    transfer_owners: Arc<Mutex<HashMap<(PeerId, String), u64>>>,
    completed: Arc<Mutex<CompletedStore>>,
    completed_handler: Arc<Mutex<Option<CompletedHandler>>>,
    peer_digests: Arc<Mutex<PeerDigests>>,
    peer_digest_order: Arc<Mutex<VecDeque<PeerId>>>,
    shutdown: Arc<AtomicBool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedFileMeta {
    pub file_name: String,
    pub total_bytes: u64,
    pub chunk_count: u32,
    pub root_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTransferMeta {
    pub peer_id: PeerId,
    pub file_name: String,
    pub total_chunks: usize,
    pub completed_chunks: usize,
    pub total_bytes: u64,
    pub root_hash: [u8; 32],
}

struct CompletedFile {
    bytes: Vec<u8>,
    chunk_count: u32,
    root_hash: [u8; 32],
}

impl CompletedFile {
    fn from_manifest(bytes: Vec<u8>, manifest: &ChunkManifest) -> Self {
        Self {
            bytes,
            chunk_count: u32::try_from(manifest.chunks.len()).unwrap_or(u32::MAX),
            root_hash: manifest.root_hash,
        }
    }
}

#[derive(Default)]
struct CompletedStore {
    files: HashMap<String, CompletedFile>,
    order: VecDeque<String>,
}

fn store_completed_with_limits(
    completed: &Mutex<CompletedStore>,
    name: String,
    file: CompletedFile,
    (max_files, max_bytes): (usize, usize),
) {
    if file.bytes.len() > max_bytes || max_files == 0 {
        return;
    }
    let mut store = lock_recover(completed);
    if store.files.remove(&name).is_some() {
        store.order.retain(|existing| existing != &name);
    }
    let mut total_bytes: usize = store.files.values().map(|f| f.bytes.len()).sum();
    while store.files.len() >= max_files || total_bytes > max_bytes - file.bytes.len() {
        let Some(oldest) = store.order.pop_front() else {
            break;
        };
        total_bytes -= store.files.remove(&oldest).map_or(0, |f| f.bytes.len());
    }
    store.order.push_back(name.clone());
    store.files.insert(name, file);
}

fn finish_completed_file(
    completed: &Mutex<CompletedStore>,
    handler: &Mutex<Option<CompletedHandler>>,
    name: String,
    bytes: Vec<u8>,
    manifest: &ChunkManifest,
) -> Result<(), NodeError> {
    let cb = lock_recover(handler).clone();
    if let Some(cb) = cb {
        return cb(&name, &bytes);
    }
    let file = CompletedFile::from_manifest(bytes, manifest);
    let limits = (MAX_COMPLETED_FILES, MAX_COMPLETED_BYTES);
    store_completed_with_limits(completed, name, file, limits);
    Ok(())
}

pub type LwwDigest = BTreeMap<String, HlcTimestamp>;
type PeerDigests = HashMap<PeerId, LwwDigest>;

fn touch_lru_peer<'a, V: Default>(
    map: &'a mut HashMap<PeerId, V>,
    order: &mut VecDeque<PeerId>,
    peer: PeerId,
    max_peers: usize,
) -> &'a mut V {
    let cap = max_peers.max(1);
    if map.contains_key(&peer) {
        order.retain(|p| *p != peer);
    } else {
        while map.len() >= cap {
            if let Some(oldest) = order.pop_front() {
                map.remove(&oldest);
            } else if let Some(&any_peer) = map.keys().next() {
                map.remove(&any_peer);
            } else {
                break;
            }
        }
    }
    order.push_back(peer);
    map.entry(peer).or_default()
}

fn record_peer_rtt(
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

fn lww_summary(map: &LwwMap<String, String>) -> LwwDigest {
    map.entries()
        .iter()
        .map(|(k, e)| (k.clone(), e.timestamp))
        .collect()
}

fn lww_delta_against(map: &LwwMap<String, String>, known: &LwwDigest) -> LwwMap<String, String> {
    let mut delta = LwwMap::new();
    for (k, entry) in map.entries() {
        if known.get(k).is_none_or(|ts| entry.timestamp > *ts) {
            match &entry.value {
                Some(v) => delta.set(k.clone(), v.clone(), entry.timestamp),
                None => delta.delete(k.clone(), entry.timestamp),
            }
        }
    }
    delta
}

fn reset_peer_digest(
    digests: &Mutex<PeerDigests>,
    order: &Mutex<VecDeque<PeerId>>,
    peer: PeerId,
    fresh: &LwwDigest,
) {
    lock_recover(digests).remove(&peer);
    lock_recover(order).retain(|p| *p != peer);
    record_peer_digest(digests, order, peer, fresh);
}

fn record_peer_digest_with_limits(
    digests: &Mutex<PeerDigests>,
    order: &Mutex<VecDeque<PeerId>>,
    peer: PeerId,
    incoming: &LwwDigest,
    (max_peers, max_keys): (usize, usize),
) {
    if incoming.is_empty() || max_peers == 0 || max_keys == 0 {
        return;
    }
    let mut map = lock_recover(digests);
    let mut fifo = lock_recover(order);
    let entry = touch_lru_peer(&mut map, &mut fifo, peer, max_peers);
    for (k, &ts) in incoming {
        if let Some(cur) = entry.get_mut(k) {
            *cur = (*cur).max(ts);
        } else {
            while entry.len() >= max_keys {
                entry.pop_first();
            }
            entry.insert(k.clone(), ts);
        }
    }
}

fn record_peer_digest(
    digests: &Mutex<PeerDigests>,
    order: &Mutex<VecDeque<PeerId>>,
    peer: PeerId,
    incoming: &LwwDigest,
) {
    let limits = (MAX_PEER_DIGEST_PEERS, MAX_PEER_DIGEST_KEYS);
    record_peer_digest_with_limits(digests, order, peer, incoming, limits);
}

struct ByteCounter(usize);

impl io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_byte_len<T: Serialize>(value: &T) -> Result<usize, NodeError> {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.0)
}

fn batch_entries<I, K, V, C, F>(iter: I, max_bytes: usize, mut push: F) -> Result<Vec<C>, NodeError>
where
    I: IntoIterator<Item = (K, V)>,
    K: Serialize,
    V: Serialize,
    C: Default,
    F: FnMut(&mut C, K, V),
{
    let budget = max_bytes.saturating_sub(128).max(1);
    let (mut batches, mut cur, mut bytes, mut count) = (Vec::new(), C::default(), 0usize, 0usize);
    for (k, v) in iter {
        let entry_bytes = json_byte_len(&(&k, &v))? + 1;
        if count > 0 && bytes + entry_bytes > budget {
            batches.push(std::mem::take(&mut cur));
            bytes = 0;
            count = 0;
        }
        push(&mut cur, k, v);
        bytes += entry_bytes;
        count += 1;
    }
    if count > 0 || batches.is_empty() {
        batches.push(cur);
    }
    Ok(batches)
}

fn split_lww_digest_batches(
    digest: &LwwDigest,
    max_bytes: usize,
) -> Result<Vec<LwwDigest>, NodeError> {
    batch_entries(
        digest.iter().map(|(k, &ts)| (k.clone(), ts)),
        max_bytes,
        |b: &mut LwwDigest, k, ts| {
            b.insert(k, ts);
        },
    )
}

fn split_lww_map_batches(
    map: &LwwMap<String, String>,
    max_bytes: usize,
) -> Result<Vec<LwwMap<String, String>>, NodeError> {
    batch_entries(
        map.entries().iter().map(|(k, e)| (k.clone(), e.clone())),
        max_bytes,
        |b: &mut LwwMap<String, String>, k, e| match e.value {
            Some(v) => b.set(k, v, e.timestamp),
            None => b.delete(k, e.timestamp),
        },
    )
}

fn validate_wire_hlc(ts: HlcTimestamp) -> Result<(), NodeError> {
    if ts.physical_ms > MAX_WIRE_HLC_PHYSICAL_MS {
        return Err(NodeError::Protocol("poisoned wire HLC timestamp".into()));
    }
    Ok(())
}

fn validate_lww_digest(digest: &LwwDigest) -> Result<(), NodeError> {
    digest.values().try_for_each(|&ts| validate_wire_hlc(ts))
}

fn validate_lww_map(map: &LwwMap<String, String>) -> Result<(), NodeError> {
    map.entries()
        .values()
        .try_for_each(|e| validate_wire_hlc(e.timestamp))
}

fn validate_wire_message(msg: &NodeMessage) -> Result<(), NodeError> {
    match msg {
        NodeMessage::SyncLwwRequest { known, .. }
        | NodeMessage::SyncLwwDigestResponse { known, .. } => validate_lww_digest(known),
        NodeMessage::SyncLwwResponse { delta, .. } => validate_lww_map(delta),
        _ => Ok(()),
    }
}

fn decode_msg(bytes: &[u8]) -> Result<NodeMessage, NodeError> {
    let msg: NodeMessage = serde_json::from_slice(bytes)?;
    validate_wire_message(&msg)?;
    Ok(msg)
}

fn send_msg(enc: &mut EncryptedStream, msg: &NodeMessage) -> Result<(), NodeError> {
    enc.send_encrypted(&serde_json::to_vec(msg)?)?;
    Ok(())
}

fn recv_msg(enc: &mut EncryptedStream) -> Result<NodeMessage, NodeError> {
    decode_msg(&enc.recv_encrypted()?)
}

fn expect_ack(enc: &mut EncryptedStream) -> Result<(), NodeError> {
    match recv_msg(enc)? {
        NodeMessage::Ack => Ok(()),
        _ => Err(NodeError::Protocol("expected Ack".into())),
    }
}

fn send_lww_digest_batches(
    enc: &mut EncryptedStream,
    digest: &LwwDigest,
    shutdown: Option<&AtomicBool>,
    build: impl Fn(LwwDigest, bool) -> NodeMessage,
) -> Result<(), NodeError> {
    let batches = split_lww_digest_batches(digest, MAX_SYNC_BATCH_BYTES)?;
    let total = batches.len();
    for (idx, batch) in batches.into_iter().enumerate() {
        if shutdown.is_some_and(|s| s.load(Ordering::SeqCst)) {
            return Ok(());
        }
        let has_more = idx + 1 < total;
        send_msg(enc, &build(batch, has_more))?;
        if has_more {
            expect_ack(enc)?;
        }
    }
    Ok(())
}

fn recv_lww_digest(enc: &mut EncryptedStream, mut acc: LwwDigest) -> Result<LwwDigest, NodeError> {
    let mut bytes = 0usize;
    loop {
        let NodeMessage::SyncLwwDigestResponse { known, has_more } = recv_msg(enc)? else {
            return Err(NodeError::Protocol("expected SyncLwwDigestResponse".into()));
        };
        bytes = bytes.saturating_add(json_byte_len(&known)?);
        if (known.is_empty() && has_more)
            || bytes > MAX_CRDT_SYNC_BYTES
            || known.len() > MAX_LWW_ENTRIES
        {
            return Err(NodeError::Protocol("invalid SyncLwwDigestResponse".into()));
        }
        for (k, ts) in known {
            acc.entry(k).and_modify(|c| *c = (*c).max(ts)).or_insert(ts);
        }
        if acc.len() > MAX_LWW_ENTRIES {
            return Err(NodeError::Protocol("LWW digest capacity exceeded".into()));
        }
        if !has_more {
            return Ok(acc);
        }
        send_msg(enc, &NodeMessage::Ack)?;
    }
}

fn send_or_set_payload(
    enc: &mut EncryptedStream,
    state: &OrSet<String>,
    ack_final: bool,
    shutdown: Option<&AtomicBool>,
) -> Result<(), NodeError> {
    let encoded = serde_json::to_vec(state)?;
    if encoded.len() + 128 <= MAX_SYNC_BATCH_BYTES {
        let msg = NodeMessage::SyncOrSetResponse {
            state: state.clone(),
        };
        send_msg(enc, &msg)?;
        if ack_final {
            expect_ack(enc)?;
        }
        return Ok(());
    }
    let chunks: Vec<&[u8]> = encoded.chunks(ORSET_CHUNK_RAW_BYTES).collect();
    let total = chunks.len();
    for (idx, chunk) in chunks.into_iter().enumerate() {
        if shutdown.is_some_and(|s| s.load(Ordering::SeqCst)) {
            return Ok(());
        }
        let has_more = idx + 1 < total;
        let msg = NodeMessage::SyncOrSetChunk {
            data: chunk.to_vec(),
            has_more,
        };
        send_msg(enc, &msg)?;
        if has_more || ack_final {
            expect_ack(enc)?;
        }
    }
    Ok(())
}

fn or_set_entries(set: &OrSet<String>) -> usize {
    set.record_count().saturating_add(set.tombstone_count())
}

fn validate_or_set(set: &OrSet<String>, max_entries: usize) -> Result<(), NodeError> {
    if or_set_entries(set) > max_entries {
        return Err(NodeError::Protocol("oversized OrSet state".into()));
    }
    Ok(())
}

fn merge_or_set_guard(
    guard: &mut OrSet<String>,
    incoming: OrSet<String>,
    max_entries: usize,
) -> Result<(), NodeError> {
    validate_or_set(&incoming, max_entries)?;
    if or_set_entries(guard).saturating_add(or_set_entries(&incoming)) <= max_entries {
        guard.merge(incoming);
        return Ok(());
    }
    let mut candidate = guard.clone();
    candidate.merge(incoming);
    if or_set_entries(&candidate) > max_entries {
        return Err(NodeError::Protocol("OrSet capacity exceeded".into()));
    }
    *guard = candidate;
    Ok(())
}

fn merge_or_set_bounded(
    target: &Mutex<OrSet<String>>,
    incoming: OrSet<String>,
    max_entries: usize,
) -> Result<(), NodeError> {
    validate_or_set(&incoming, max_entries)?;
    merge_or_set_guard(&mut lock_recover(target), incoming, max_entries)
}

fn merge_lww_guard(
    guard: &mut LwwMap<String, String>,
    incoming: LwwMap<String, String>,
    max_entries: usize,
) -> Result<(), NodeError> {
    validate_lww_map(&incoming)?;
    if incoming.entries().len() > max_entries {
        return Err(NodeError::Protocol("oversized LWW state".into()));
    }
    let new_keys = incoming
        .entries()
        .keys()
        .filter(|k| !guard.entries().contains_key(*k))
        .count();
    if guard.entries().len().saturating_add(new_keys) > max_entries {
        return Err(NodeError::Protocol("LWW capacity exceeded".into()));
    }
    guard.merge(incoming);
    Ok(())
}

fn merge_lww_bounded(
    target: &Mutex<LwwMap<String, String>>,
    incoming: LwwMap<String, String>,
    max_entries: usize,
) -> Result<(), NodeError> {
    merge_lww_guard(&mut lock_recover(target), incoming, max_entries)
}

fn recv_or_set_payload(enc: &mut EncryptedStream) -> Result<OrSet<String>, NodeError> {
    let (mut buf, mut has_more) = match recv_msg(enc)? {
        NodeMessage::SyncOrSetResponse { state } => return Ok(state),
        NodeMessage::SyncOrSetChunk { data, has_more } => {
            if (data.is_empty() && has_more) || data.len() > MAX_CRDT_SYNC_BYTES {
                return Err(NodeError::Protocol("invalid SyncOrSetChunk".into()));
            }
            (data, has_more)
        }
        _ => return Err(NodeError::Protocol("expected SyncOrSetResponse".into())),
    };
    while has_more {
        send_msg(enc, &NodeMessage::Ack)?;
        let (data, more) = match recv_msg(enc)? {
            NodeMessage::SyncOrSetChunk { data, has_more } => (data, has_more),
            _ => return Err(NodeError::Protocol("expected SyncOrSetChunk".into())),
        };
        if (data.is_empty() && more) || buf.len() + data.len() > MAX_CRDT_SYNC_BYTES {
            return Err(NodeError::Protocol("oversized OrSet sync payload".into()));
        }
        buf.extend_from_slice(&data);
        has_more = more;
    }
    Ok(serde_json::from_slice(&buf)?)
}

pub struct MeshNode {
    pub identity: Arc<PeerIdentity>,
    pub local_addr: SocketAddr,
    lww_map: Arc<Mutex<LwwMap<String, String>>>,
    or_set: Arc<Mutex<OrSet<String>>>,
    peer_lww_digests: Arc<Mutex<PeerDigests>>,
    peer_digest_order: Arc<Mutex<VecDeque<PeerId>>>,
    transfer_states: Arc<Mutex<HashMap<(PeerId, String), TransferState>>>,
    transfer_owners: Arc<Mutex<HashMap<(PeerId, String), u64>>>,
    completed: Arc<Mutex<CompletedStore>>,
    completed_handler: Arc<Mutex<Option<CompletedHandler>>>,
    peer_rtts: Arc<Mutex<HashMap<PeerId, u64>>>,
    peer_rtt_order: Arc<Mutex<VecDeque<PeerId>>>,
    trusted_peers: Arc<Mutex<Option<HashSet<PeerId>>>>,
    active_peers: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    shutdown_state: Mutex<ShutdownPhase>,
    shutdown_cv: Condvar,
    workers: Arc<Mutex<HashMap<u64, WorkerEntry>>>,
    listener_handle: Mutex<Option<JoinHandle<()>>>,
}

impl MeshNode {
    pub fn bind(identity: PeerIdentity, bind_addr: &str) -> Result<Self, NodeError> {
        Self::bind_with_trusted(identity, bind_addr, None)
    }

    pub fn bind_with_trusted(
        identity: PeerIdentity,
        bind_addr: &str,
        trusted_peers: Option<HashSet<PeerId>>,
    ) -> Result<Self, NodeError> {
        Self::bind_inner(identity, bind_addr, trusted_peers, None)
    }

    /// Binds a node with an optional trust allowlist and a completion handler installed before accepting peers.
    pub fn bind_with_completed_handler(
        identity: PeerIdentity,
        bind_addr: &str,
        trusted_peers: Option<HashSet<PeerId>>,
        handler: CompletedHandler,
    ) -> Result<Self, NodeError> {
        Self::bind_inner(identity, bind_addr, trusted_peers, Some(handler))
    }

    fn bind_inner(
        identity: PeerIdentity,
        bind_addr: &str,
        trusted_peers: Option<HashSet<PeerId>>,
        handler: Option<CompletedHandler>,
    ) -> Result<Self, NodeError> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let peer_id = identity.peer_id();
        let identity = Arc::new(identity);
        let lww_map = Arc::new(Mutex::new(LwwMap::new()));
        let or_set = Arc::new(Mutex::new(OrSet::new(peer_id)));
        let peer_lww_digests = Arc::new(Mutex::new(HashMap::new()));
        let peer_digest_order = Arc::new(Mutex::new(VecDeque::new()));
        let transfer_states = Arc::new(Mutex::new(HashMap::new()));
        let transfer_owners = Arc::new(Mutex::new(HashMap::new()));
        let completed = Arc::new(Mutex::new(CompletedStore::default()));
        let completed_handler = Arc::new(Mutex::new(handler));
        let peer_rtts = Arc::new(Mutex::new(HashMap::new()));
        let peer_rtt_order = Arc::new(Mutex::new(VecDeque::new()));
        let trusted_peers = Arc::new(Mutex::new(trusted_peers));
        let active_peers = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let workers = Arc::new(Mutex::new(HashMap::new()));

        let node = Self {
            identity,
            local_addr,
            lww_map,
            or_set,
            peer_lww_digests,
            peer_digest_order,
            transfer_states,
            transfer_owners,
            completed,
            completed_handler,
            peer_rtts,
            peer_rtt_order,
            trusted_peers,
            active_peers,
            shutdown,
            shutdown_state: Mutex::new(ShutdownPhase::Running),
            shutdown_cv: Condvar::new(),
            workers,
            listener_handle: Mutex::new(None),
        };
        *lock_recover(&node.listener_handle) = Some(node.start_accept_loop(listener));
        Ok(node)
    }

    /// Installs or clears the callback invoked before Ack when a file transfer finishes.
    pub fn set_completed_handler(&self, handler: Option<CompletedHandler>) {
        *lock_recover(&self.completed_handler) = handler;
    }

    pub fn set_trusted_peers(&self, trusted_peers: Option<HashSet<PeerId>>) {
        *lock_recover(&self.trusted_peers) = trusted_peers;
    }

    pub fn trusted_peers(&self) -> Option<HashSet<PeerId>> {
        lock_recover(&self.trusted_peers).clone()
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        {
            let mut phase = lock_recover(&self.shutdown_state);
            match *phase {
                ShutdownPhase::Complete => return,
                ShutdownPhase::InProgress => {
                    while *phase != ShutdownPhase::Complete {
                        phase = self
                            .shutdown_cv
                            .wait(phase)
                            .unwrap_or_else(|e| e.into_inner());
                    }
                    return;
                }
                ShutdownPhase::Running => *phase = ShutdownPhase::InProgress,
            }
        }
        let _complete = ShutdownCompleteGuard(&self.shutdown_state, &self.shutdown_cv);
        if let Some(h) = lock_recover(&self.listener_handle).take() {
            let _ = h.join();
        }
        let entries: Vec<_> = lock_recover(&self.workers).drain().collect();
        for (_, (stream, _)) in &entries {
            if let Some(s) = stream {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
        for (_, (_, h)) in entries {
            let _ = h.join();
        }
    }

    pub fn peer_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn active_peers(&self) -> usize {
        self.active_peers.load(Ordering::SeqCst)
    }

    pub fn completed_file_count(&self) -> usize {
        lock_recover(&self.completed).files.len()
    }

    pub fn completed_file_bytes(&self, file_name: &str) -> Option<Vec<u8>> {
        lock_recover(&self.completed)
            .files
            .get(file_name)
            .map(|f| f.bytes.clone())
    }

    pub fn completed_snapshots(&self) -> Vec<CompletedFileMeta> {
        let mut out: Vec<_> = lock_recover(&self.completed)
            .files
            .iter()
            .map(|(name, f)| CompletedFileMeta {
                file_name: name.clone(),
                total_bytes: f.bytes.len() as u64,
                chunk_count: f.chunk_count,
                root_hash: f.root_hash,
            })
            .collect();
        out.sort_by(|a, b| a.file_name.cmp(&b.file_name));
        out
    }

    pub fn drain_completed_files(&self) -> Vec<(String, Vec<u8>)> {
        let mut store = lock_recover(&self.completed);
        store.order.clear();
        store.files.drain().map(|(k, v)| (k, v.bytes)).collect()
    }

    pub fn set_lww(&self, key: String, value: String, timestamp: HlcTimestamp) {
        lock_recover(&self.lww_map).set(key, value, timestamp);
    }

    pub fn delete_lww(&self, key: String, timestamp: HlcTimestamp) {
        lock_recover(&self.lww_map).delete(key, timestamp);
    }

    pub fn get_lww(&self, key: &str) -> Option<String> {
        lock_recover(&self.lww_map).get(&key.to_string()).cloned()
    }

    pub fn merge_lww(&self, other: LwwMap<String, String>) {
        lock_recover(&self.lww_map).merge(other);
    }

    pub fn lww_snapshot(&self) -> LwwMap<String, String> {
        lock_recover(&self.lww_map).clone()
    }

    pub fn insert_or_set(&self, element: String) -> Result<(), NodeError> {
        let mut guard = lock_recover(&self.or_set);
        if or_set_entries(&guard) >= MAX_ORSET_ENTRIES {
            return Err(NodeError::Protocol("OrSet capacity exceeded".into()));
        }
        guard
            .try_insert(element)
            .map(|_| ())
            .map_err(|e| NodeError::Protocol(e.to_string()))
    }

    pub fn remove_or_set(&self, element: &str) {
        lock_recover(&self.or_set).remove(&element.to_string());
    }

    pub fn merge_or_set(&self, incoming: OrSet<String>) -> Result<(), NodeError> {
        merge_or_set_bounded(&self.or_set, incoming, MAX_ORSET_ENTRIES)
    }

    pub fn or_set_snapshot(&self) -> OrSet<String> {
        lock_recover(&self.or_set).clone()
    }

    pub fn active_transfer_snapshots(&self) -> Vec<ActiveTransferMeta> {
        let mut out: Vec<_> = lock_recover(&self.transfer_states)
            .iter()
            .map(|((peer_id, _), st)| {
                let total_chunks = st.manifest.chunks.len();
                ActiveTransferMeta {
                    peer_id: *peer_id,
                    file_name: st.manifest.file_name.clone(),
                    total_chunks,
                    completed_chunks: total_chunks.saturating_sub(st.missing_chunks().len()),
                    total_bytes: st.manifest.total_size,
                    root_hash: st.manifest.root_hash,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            a.file_name
                .cmp(&b.file_name)
                .then_with(|| a.peer_id.cmp(&b.peer_id))
        });
        out
    }

    pub fn peer_rtt_snapshots(&self) -> HashMap<PeerId, u64> {
        lock_recover(&self.peer_rtts).clone()
    }

    pub fn peer_digest_snapshot(&self, peer: PeerId) -> Option<LwwDigest> {
        lock_recover(&self.peer_lww_digests).get(&peer).cloned()
    }

    fn session_state(&self) -> SessionState {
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

    fn start_accept_loop(&self, listener: TcpListener) -> JoinHandle<()> {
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

    fn accept_loop_with(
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

    fn on_chunk(
        session_id: u64,
        chunk: (PeerId, &str, usize, &[u8]),
        xfer: &Arc<Mutex<HashMap<(PeerId, String), TransferState>>>,
        owners: &Arc<Mutex<HashMap<(PeerId, String), u64>>>,
        completion: (
            &Arc<Mutex<CompletedStore>>,
            &Arc<Mutex<Option<CompletedHandler>>>,
        ),
    ) -> Result<bool, NodeError> {
        let (completed, completed_handler) = completion;
        let (peer, name, idx, data) = chunk;
        let key = (peer, name.to_string());
        let completed_state = {
            let mut states = lock_recover(xfer);
            let mut owner_map = lock_recover(owners);
            let Some(state) = states.get_mut(&key) else {
                return Err(NodeError::Protocol(format!("unknown transfer: {name}")));
            };
            if owner_map.get(&key).copied() != Some(session_id) {
                return Err(NodeError::Protocol(format!(
                    "transfer not owned by session: {name}"
                )));
            }
            if state.is_chunk_received(idx) {
                return Ok(false);
            }
            if let Err(err) = state.verify_and_store_chunk(idx, data) {
                states.remove(&key);
                owner_map.remove(&key);
                return Err(err.into());
            }
            if state.is_complete() {
                owner_map.remove(&key);
                states.remove(&key)
            } else {
                None
            }
        };
        if let Some(state) = completed_state {
            let bytes = state.reassemble()?;
            finish_completed_file(
                completed,
                completed_handler,
                name.to_string(),
                bytes,
                &state.manifest,
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    fn handle_peer_session(
        session_id: u64,
        enc: &mut EncryptedStream,
        state: SessionState,
    ) -> Result<(), NodeError> {
        let remote_peer = enc.remote_peer();
        let SessionState {
            lww_map,
            or_set,
            transfer_states,
            transfer_owners,
            completed,
            completed_handler,
            peer_digests,
            peer_digest_order,
            shutdown,
        } = state;
        let mut transfer_guard = PeerTransferGuard {
            session_id,
            peer: remote_peer,
            names: HashSet::new(),
            states: Arc::clone(&transfer_states),
            owners: Arc::clone(&transfer_owners),
        };
        let mut pending_lww_known: Option<(LwwDigest, usize)> = None;
        let mut pending_lww_delta: Option<LwwMap<String, String>> = None;
        let mut lww_resp_bytes = 0usize;
        let mut pending_or_set: Option<Vec<u8>> = None;
        while !shutdown.load(Ordering::SeqCst) {
            let Ok(plaintext) = enc.recv_encrypted() else {
                break;
            };
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            let msg = decode_msg(&plaintext)?;
            if pending_lww_known.is_some() && !matches!(msg, NodeMessage::SyncLwwRequest { .. }) {
                return Err(NodeError::Protocol(
                    "expected SyncLwwRequest continuation".into(),
                ));
            }
            if pending_lww_delta.is_some() && !matches!(msg, NodeMessage::SyncLwwResponse { .. }) {
                return Err(NodeError::Protocol(
                    "expected SyncLwwResponse continuation".into(),
                ));
            }
            if pending_or_set.is_some() && !matches!(msg, NodeMessage::SyncOrSetChunk { .. }) {
                return Err(NodeError::Protocol(
                    "expected SyncOrSetChunk continuation".into(),
                ));
            }
            match msg {
                NodeMessage::SyncLwwRequest { known, has_more } => {
                    if known.is_empty() && has_more {
                        return Err(NodeError::Protocol("empty SyncLwwRequest batch".into()));
                    }
                    let (mut acc, mut bytes) = pending_lww_known.take().unwrap_or_default();
                    bytes += json_byte_len(&known)?;
                    if bytes > MAX_CRDT_SYNC_BYTES {
                        return Err(NodeError::Protocol("oversized LWW digest payload".into()));
                    }
                    {
                        let map = lock_recover(&lww_map);
                        for (k, ts) in known {
                            if map.get_entry(&k).is_some() {
                                acc.entry(k).and_modify(|c| *c = (*c).max(ts)).or_insert(ts);
                            }
                        }
                    }
                    if has_more {
                        pending_lww_known = Some((acc, bytes));
                        send_msg(enc, &NodeMessage::Ack)?;
                        continue;
                    }
                    record_peer_digest(&peer_digests, &peer_digest_order, remote_peer, &acc);
                    let delta = lww_delta_against(&lock_recover(&lww_map), &acc);
                    let batches = split_lww_map_batches(&delta, MAX_SYNC_BATCH_BYTES)?;
                    let total = batches.len();
                    for (idx, batch) in batches.into_iter().enumerate() {
                        if shutdown.load(Ordering::SeqCst) {
                            return Ok(());
                        }
                        let has_more = idx + 1 < total;
                        let resp = NodeMessage::SyncLwwResponse {
                            delta: batch,
                            has_more,
                        };
                        send_msg(enc, &resp)?;
                        if has_more {
                            expect_ack(enc)?;
                        }
                    }
                }
                NodeMessage::SyncLwwResponse { delta, has_more } => {
                    if delta.entries().is_empty() && has_more {
                        return Err(NodeError::Protocol("empty SyncLwwResponse batch".into()));
                    }
                    lww_resp_bytes = lww_resp_bytes.saturating_add(json_byte_len(&delta)?);
                    if lww_resp_bytes > MAX_CRDT_SYNC_BYTES {
                        return Err(NodeError::Protocol("oversized LWW sync payload".into()));
                    }
                    let mut acc = pending_lww_delta.take().unwrap_or_default();
                    merge_lww_guard(&mut acc, delta, MAX_LWW_ENTRIES)?;
                    if has_more {
                        pending_lww_delta = Some(acc);
                    } else {
                        let summary = lww_summary(&acc);
                        merge_lww_bounded(&lww_map, acc, MAX_LWW_ENTRIES)?;
                        record_peer_digest(
                            &peer_digests,
                            &peer_digest_order,
                            remote_peer,
                            &summary,
                        );
                    }
                    send_msg(enc, &NodeMessage::Ack)?;
                }
                NodeMessage::SyncLwwDigestRequest => {
                    let digest = lww_summary(&lock_recover(&lww_map));
                    send_lww_digest_batches(enc, &digest, Some(&shutdown), |known, has_more| {
                        NodeMessage::SyncLwwDigestResponse { known, has_more }
                    })?;
                }
                NodeMessage::SyncLwwDigestResponse { .. } => {
                    return Err(NodeError::Protocol(
                        "unexpected SyncLwwDigestResponse".into(),
                    ));
                }
                NodeMessage::SyncOrSetRequest => {
                    let state = lock_recover(&or_set).clone();
                    send_or_set_payload(enc, &state, false, Some(&shutdown))?;
                }
                NodeMessage::SyncOrSetResponse { state } => {
                    merge_or_set_bounded(&or_set, state, MAX_ORSET_ENTRIES)?;
                    send_msg(enc, &NodeMessage::Ack)?;
                }
                NodeMessage::SyncOrSetChunk { data, has_more } => {
                    if data.is_empty() && has_more {
                        return Err(NodeError::Protocol("empty SyncOrSetChunk".into()));
                    }
                    let mut buf = pending_or_set.take().unwrap_or_default();
                    if buf.len() + data.len() > MAX_CRDT_SYNC_BYTES {
                        return Err(NodeError::Protocol("oversized OrSet sync payload".into()));
                    }
                    buf.extend_from_slice(&data);
                    if has_more {
                        pending_or_set = Some(buf);
                    } else {
                        let state: OrSet<String> = serde_json::from_slice(&buf)?;
                        merge_or_set_bounded(&or_set, state, MAX_ORSET_ENTRIES)?;
                    }
                    send_msg(enc, &NodeMessage::Ack)?;
                }
                NodeMessage::SendFileManifest { manifest } => {
                    manifest.validate(MAX_TRANSFER_BYTES)?;
                    let name = manifest.file_name.clone();
                    let key = (remote_peer, name.clone());
                    if manifest.total_size == 0 {
                        {
                            let mut states = lock_recover(&transfer_states);
                            let mut owners = lock_recover(&transfer_owners);
                            if states.contains_key(&key)
                                && owners.get(&key).copied() != Some(session_id)
                            {
                                return Err(NodeError::Protocol(
                                    "transfer already in progress".into(),
                                ));
                            }
                            states.remove(&key);
                            owners.remove(&key);
                            transfer_guard.names.remove(&name);
                        }
                        finish_completed_file(
                            &completed,
                            &completed_handler,
                            name,
                            Vec::new(),
                            &manifest,
                        )?;
                    } else {
                        let new_state = TransferState::new(manifest)?;
                        {
                            let mut states = lock_recover(&transfer_states);
                            let mut owners = lock_recover(&transfer_owners);
                            if states.contains_key(&key)
                                && owners.get(&key).copied() != Some(session_id)
                            {
                                return Err(NodeError::Protocol(
                                    "transfer already in progress".into(),
                                ));
                            }
                            if states.len() >= MAX_ACTIVE_TRANSFERS && !states.contains_key(&key) {
                                return Err(NodeError::TransferCapacityReached);
                            }
                            states.insert(key.clone(), new_state);
                            owners.insert(key, session_id);
                            transfer_guard.names.insert(name);
                        }
                    }
                    send_msg(enc, &NodeMessage::Ack)?;
                }
                NodeMessage::SendFileChunk {
                    file_name,
                    chunk_index,
                    data,
                } => {
                    if Self::on_chunk(
                        session_id,
                        (remote_peer, &file_name, chunk_index, &data),
                        &transfer_states,
                        &transfer_owners,
                        (&completed, &completed_handler),
                    )? {
                        transfer_guard.names.remove(&file_name);
                    }
                    send_msg(enc, &NodeMessage::Ack)?;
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

    fn connect_peer(&self, peer_addr: SocketAddr) -> Result<EncryptedStream, NodeError> {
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

    pub fn sync_lww_with(&self, peer_addr: SocketAddr) -> Result<(), NodeError> {
        let mut enc = self.connect_peer(peer_addr)?;
        let peer = enc.remote_peer();
        let known = lww_summary(&lock_recover(&self.lww_map));
        send_lww_digest_batches(&mut enc, &known, None, |known, has_more| {
            NodeMessage::SyncLwwRequest { known, has_more }
        })?;
        let mut delta = LwwMap::new();
        let mut pulled_bytes = 0usize;
        loop {
            let (batch, has_more) = match recv_msg(&mut enc)? {
                NodeMessage::SyncLwwResponse { delta, has_more } => (delta, has_more),
                _ => return Err(NodeError::Protocol("expected SyncLwwResponse".into())),
            };
            if batch.entries().is_empty() && has_more {
                return Err(NodeError::Protocol("empty SyncLwwResponse batch".into()));
            }
            pulled_bytes = pulled_bytes.saturating_add(json_byte_len(&batch)?);
            if pulled_bytes > MAX_CRDT_SYNC_BYTES {
                return Err(NodeError::Protocol("oversized LWW sync payload".into()));
            }
            merge_lww_guard(&mut delta, batch, MAX_LWW_ENTRIES)?;
            if !has_more {
                break;
            }
            send_msg(&mut enc, &NodeMessage::Ack)?;
        }
        send_msg(&mut enc, &NodeMessage::SyncLwwDigestRequest)?;
        let peer_known = recv_lww_digest(&mut enc, lww_summary(&delta))?;
        let my_delta = {
            let mut guard = lock_recover(&self.lww_map);
            let local_delta = lww_delta_against(&guard, &peer_known);
            merge_lww_guard(&mut guard, delta, MAX_LWW_ENTRIES)?;
            local_delta
        };
        reset_peer_digest(
            &self.peer_lww_digests,
            &self.peer_digest_order,
            peer,
            &peer_known,
        );
        let batches = split_lww_map_batches(&my_delta, MAX_SYNC_BATCH_BYTES)?;
        let total = batches.len();
        for (idx, batch) in batches.into_iter().enumerate() {
            let has_more = idx + 1 < total;
            let pushed_summary = lww_summary(&batch);
            let msg = NodeMessage::SyncLwwResponse {
                delta: batch,
                has_more,
            };
            send_msg(&mut enc, &msg)?;
            expect_ack(&mut enc)?;
            record_peer_digest(
                &self.peer_lww_digests,
                &self.peer_digest_order,
                peer,
                &pushed_summary,
            );
        }
        Ok(())
    }

    /// Synchronizes OrSet state bidirectionally with the peer at `peer_addr`.
    pub fn sync_or_set_with(&self, peer_addr: SocketAddr) -> Result<(), NodeError> {
        let mut enc = self.connect_peer(peer_addr)?;
        send_msg(&mut enc, &NodeMessage::SyncOrSetRequest)?;
        let remote_state = recv_or_set_payload(&mut enc)?;
        validate_or_set(&remote_state, MAX_ORSET_ENTRIES)?;
        let my_state = {
            let mut guard = lock_recover(&self.or_set);
            let local = guard.clone();
            merge_or_set_guard(&mut guard, remote_state, MAX_ORSET_ENTRIES)?;
            local
        };
        send_or_set_payload(&mut enc, &my_state, true, None)
    }

    pub fn send_file_to(
        &self,
        peer_addr: SocketAddr,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<(), NodeError> {
        let manifest = ChunkManifest::build(file_name.to_string(), bytes, 64 * 1024)?;
        let mut enc = self.connect_peer(peer_addr)?;

        send_msg(
            &mut enc,
            &NodeMessage::SendFileManifest {
                manifest: manifest.clone(),
            },
        )?;
        expect_ack(&mut enc)?;

        for chunk_info in &manifest.chunks {
            let start = chunk_info.offset as usize;
            let end = start + chunk_info.length;
            let chunk_data = bytes[start..end].to_vec();
            let chunk_msg = NodeMessage::SendFileChunk {
                file_name: file_name.to_string(),
                chunk_index: chunk_info.index,
                data: chunk_data,
            };
            send_msg(&mut enc, &chunk_msg)?;
            expect_ack(&mut enc)?;
        }
        Ok(())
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

impl Drop for MeshNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_completed_enforces_fifo_byte_and_count_limits() {
        let store = Mutex::new(CompletedStore::default());
        let put = |n: &str, v: &[u8]| {
            let f = CompletedFile {
                bytes: v.to_vec(),
                chunk_count: 1,
                root_hash: [0; 32],
            };
            store_completed_with_limits(&store, n.into(), f, (4, 8));
        };
        put("a", b"1111");
        put("b", b"2222");
        put("a", b"3333");
        put("c", b"4444");
        let guard = store.lock().unwrap();
        assert_eq!(guard.files.len(), 2);
        assert!(!guard.files.contains_key("b"));
        assert_eq!(guard.files["a"].bytes, b"3333");
        assert_eq!(guard.files["c"].bytes, b"4444");
        drop(guard);
        put("huge", &[9u8; 9]);
        assert!(!store.lock().unwrap().files.contains_key("huge"));
        assert_eq!(store.lock().unwrap().files.len(), 2);
    }

    #[test]
    fn drain_completed_files_clears_fifo_order() {
        let node = loopback_node();
        let man = ChunkManifest::build("k.bin".into(), b"data", 64 * 1024).unwrap();
        let f = CompletedFile::from_manifest(b"data".to_vec(), &man);
        store_completed_with_limits(&node.completed, "k.bin".into(), f, (4, 64));
        assert_eq!(node.drain_completed_files().len(), 1);
        let guard = node.completed.lock().unwrap();
        assert!(guard.files.is_empty() && guard.order.is_empty());
    }

    #[test]
    fn split_lww_batches_respects_budget_and_preserves_tombstones() {
        let mut rng = rand_core::OsRng;
        let pid = PeerIdentity::generate(&mut rng).peer_id();
        let mut map = LwwMap::new();
        for i in 0..8 {
            let ts = HlcTimestamp::new(10 + i, 0, pid);
            if i % 2 == 0 {
                map.set(format!("k_{i}"), "val_0123456789".into(), ts);
            } else {
                map.delete(format!("k_{i}"), ts);
            }
        }
        let digest = lww_summary(&map);
        let d_batches = split_lww_digest_batches(&digest, 300).unwrap();
        assert!(d_batches.len() > 1);
        let merged_d: LwwDigest = d_batches.into_iter().flatten().collect();
        assert_eq!(merged_d, digest);

        let m_batches = split_lww_map_batches(&map, 320).unwrap();
        assert!(m_batches.len() > 1);
        let mut rebuilt = LwwMap::new();
        for b in m_batches {
            rebuilt.merge(b);
        }
        assert_eq!(rebuilt, map);
    }

    fn loopback_node() -> MeshNode {
        let mut rng = rand_core::OsRng;
        MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap()
    }

    #[test]
    fn shutdown_waits_for_concurrent_in_flight_workers() {
        let node = Arc::new(loopback_node());
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let worker_done = Arc::new(AtomicBool::new(false));
        let (done_bg, slots) = (Arc::clone(&worker_done), Arc::clone(&node.active_peers));
        slots.fetch_add(1, Ordering::SeqCst);
        let handle = std::thread::spawn(move || {
            let _ = rx.recv();
            done_bg.store(true, Ordering::SeqCst);
            slots.fetch_sub(1, Ordering::SeqCst);
        });
        node.workers.lock().unwrap().insert(999, (None, handle));
        let n1 = Arc::clone(&node);
        let t1 = std::thread::spawn(move || n1.shutdown());
        let _ = (0..400).find(|_| {
            if node.workers.lock().unwrap().is_empty() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
            false
        });
        let t2_done = Arc::new(AtomicBool::new(false));
        let (t2_flag, n2) = (Arc::clone(&t2_done), Arc::clone(&node));
        let t2 = std::thread::spawn(move || {
            n2.shutdown();
            t2_flag.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(40));
        let early = t2_done.load(Ordering::SeqCst) && !worker_done.load(Ordering::SeqCst);
        let _ = tx.send(());
        t1.join().unwrap();
        t2.join().unwrap();
        assert!(!early && worker_done.load(Ordering::SeqCst) && node.active_peers() == 0);
    }

    #[test]
    fn shutdown_and_accept_loop_survive_poisoned_workers_lock() {
        let node = loopback_node();
        let w = Arc::clone(&node.workers);
        let _ = std::thread::spawn(move || {
            let _g = w.lock().unwrap();
            panic!("poison");
        })
        .join();
        let probe = loopback_node();
        let first_ok = probe.ping_peer(node.local_addr()).is_ok();
        let second_ok = probe.ping_peer(node.local_addr()).is_ok();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| node.shutdown()));
        if res.is_err() {
            node.shutdown.store(true, Ordering::SeqCst);
            std::mem::forget(node);
            panic!("shutdown panicked on poisoned workers lock");
        }
        assert!(first_ok && second_ok, "accept loop exited on poisoned lock");
    }

    #[test]
    fn accept_loop_continues_on_transient_errors_and_breaks_on_fatal() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _c1 = TcpStream::connect(addr).unwrap();
        let (s1, _) = listener.accept().unwrap();
        let _c2 = TcpStream::connect(addr).unwrap();
        let (s2, _) = listener.accept().unwrap();

        let mut events = VecDeque::from([
            Err(io::Error::from(io::ErrorKind::Interrupted)),
            Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
            Err(io::Error::from(io::ErrorKind::ConnectionReset)),
            Err(io::Error::from(io::ErrorKind::TimedOut)),
            Err(io::Error::from(io::ErrorKind::ResourceBusy)),
            Err(io::Error::from(io::ErrorKind::OutOfMemory)),
            #[cfg(unix)]
            Err(io::Error::from_raw_os_error(24)),
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Ok(s1),
            Err(io::Error::from(io::ErrorKind::InvalidInput)),
            Ok(s2),
        ]);
        let shutdown = AtomicBool::new(false);
        let active_peers = Arc::new(AtomicUsize::new(0));
        let workers = Arc::new(Mutex::new(HashMap::new()));
        let accepted = Arc::new(AtomicUsize::new(0));
        let acc_bg = Arc::clone(&accepted);
        MeshNode::accept_loop_with(
            &shutdown,
            &active_peers,
            &workers,
            || events.pop_front().unwrap(),
            move |_stream, guard| {
                acc_bg.fetch_add(1, Ordering::SeqCst);
                Ok(std::thread::spawn(move || drop(guard)))
            },
        );
        let entries: Vec<_> = workers.lock().unwrap().drain().collect();
        for (_, (_, h)) in entries {
            let _ = h.join();
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn accept_loop_recovers_from_worker_spawn_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _c1 = TcpStream::connect(addr).unwrap();
        let (s1, _) = listener.accept().unwrap();
        let _c2 = TcpStream::connect(addr).unwrap();
        let (s2, _) = listener.accept().unwrap();
        let mut events = VecDeque::from([Ok(s1), Ok(s2)]);
        let shutdown = AtomicBool::new(false);
        let active_peers = Arc::new(AtomicUsize::new(0));
        let workers = Arc::new(Mutex::new(HashMap::new()));
        let attempts = Arc::new(AtomicUsize::new(0));
        let att_bg = Arc::clone(&attempts);
        MeshNode::accept_loop_with(
            &shutdown,
            &active_peers,
            &workers,
            || {
                events
                    .pop_front()
                    .unwrap_or_else(|| Err(io::Error::from(io::ErrorKind::InvalidInput)))
            },
            move |_stream, guard| {
                if att_bg.fetch_add(1, Ordering::SeqCst) == 0 {
                    drop(guard);
                    return Err(io::Error::other("spawn failed"));
                }
                Ok(std::thread::spawn(move || drop(guard)))
            },
        );
        assert!(!workers.is_poisoned());
        let entries: Vec<_> = workers.lock().unwrap().drain().collect();
        for (_, (_, h)) in entries {
            let _ = h.join();
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(active_peers.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn lru_bounds_enforce_peer_key_and_orset_caps() {
        let mut rng = rand_core::OsRng;
        let (p1, p2, p3) = (
            PeerIdentity::generate(&mut rng).peer_id(),
            PeerIdentity::generate(&mut rng).peer_id(),
            PeerIdentity::generate(&mut rng).peer_id(),
        );
        let (rtts, order) = (Mutex::new(HashMap::new()), Mutex::new(VecDeque::new()));
        record_peer_rtt(&rtts, &order, p1, 10, 2);
        record_peer_rtt(&rtts, &order, p2, 20, 2);
        record_peer_rtt(&rtts, &order, p1, 15, 2);
        record_peer_rtt(&rtts, &order, p3, 30, 2);
        let rg = rtts.lock().unwrap();
        assert_eq!(rg.len(), 2);
        assert!(rg.get(&p1) == Some(&15) && !rg.contains_key(&p2) && rg.get(&p3) == Some(&30));

        let (digs, dord) = (Mutex::new(HashMap::new()), Mutex::new(VecDeque::new()));
        let ts = HlcTimestamp::new(5, 0, p1);
        let d_many = LwwDigest::from([("a".into(), ts), ("b".into(), ts), ("c".into(), ts)]);
        record_peer_digest_with_limits(&digs, &dord, p1, &d_many, (2, 2));
        record_peer_digest_with_limits(
            &digs,
            &dord,
            p2,
            &LwwDigest::from([("x".into(), ts)]),
            (2, 2),
        );
        record_peer_digest_with_limits(
            &digs,
            &dord,
            p1,
            &LwwDigest::from([("c".into(), ts)]),
            (2, 2),
        );
        record_peer_digest_with_limits(
            &digs,
            &dord,
            p3,
            &LwwDigest::from([("y".into(), ts)]),
            (2, 2),
        );
        let dg = digs.lock().unwrap();
        assert!(dg.len() == 2 && dg[&p1].len() == 2 && !dg.contains_key(&p2));

        let target = Mutex::new(OrSet::new(p1));
        let mut s1 = OrSet::new(p2);
        s1.insert("x".into());
        s1.insert("y".into());
        merge_or_set_bounded(&target, s1.clone(), 2).unwrap();
        merge_or_set_bounded(&target, s1, 2).unwrap();
        let mut s2 = OrSet::new(p3);
        s2.insert("z".into());
        assert!(matches!(
            merge_or_set_bounded(&target, s2, 2),
            Err(NodeError::Protocol(_))
        ));
        let mut tombs = OrSet::new(p3);
        for i in 0..3 {
            let k = format!("t{i}");
            tombs.insert(k.clone());
            tombs.remove(&k);
        }
        assert!(matches!(
            merge_or_set_bounded(&target, tombs, 2),
            Err(NodeError::Protocol(_))
        ));
        assert_eq!(target.lock().unwrap().elements().len(), 2);
    }

    fn poison_lock<T: Send + 'static>(mutex: &Arc<Mutex<T>>) {
        let m = Arc::clone(mutex);
        let _ = std::thread::spawn(move || {
            let _g = m.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
    }

    #[test]
    fn poisoned_crdt_and_trust_locks_survive_operations() {
        let (node_a, node_b) = (loopback_node(), loopback_node());
        let ts = HlcTimestamp::new(100, 0, node_b.peer_id());
        lock_recover(&node_b.lww_map).set("k".into(), "v".into(), ts);
        lock_recover(&node_b.or_set).insert("el".into());
        poison_lock(&node_a.trusted_peers);
        poison_lock(&node_a.lww_map);
        poison_lock(&node_a.or_set);
        poison_lock(&node_a.peer_lww_digests);

        node_a.set_trusted_peers(Some(HashSet::from([node_b.peer_id()])));
        assert_eq!(
            node_a.trusted_peers(),
            Some(HashSet::from([node_b.peer_id()]))
        );
        node_a.sync_lww_with(node_b.local_addr()).unwrap();
        node_b.sync_or_set_with(node_a.local_addr()).unwrap();
        assert_eq!(
            lock_recover(&node_a.lww_map)
                .get(&"k".into())
                .map(String::as_str),
            Some("v")
        );
        assert!(lock_recover(&node_a.or_set).contains(&"el".into()));
    }

    #[test]
    fn peer_transfer_guard_drop_recovers_poisoned_locks() {
        let pid = PeerIdentity::generate(&mut rand_core::OsRng).peer_id();
        let man = ChunkManifest::build("leak.bin".into(), b"data", 64 * 1024).unwrap();
        for poison_owners in [false, true] {
            let states = Arc::new(Mutex::new(HashMap::new()));
            let owners = Arc::new(Mutex::new(HashMap::new()));
            let key = (pid, "leak.bin".to_string());
            lock_recover(&states).insert(key.clone(), TransferState::new(man.clone()).unwrap());
            lock_recover(&owners).insert(key, 7);
            let guard = PeerTransferGuard {
                session_id: 7,
                peer: pid,
                names: HashSet::from(["leak.bin".into()]),
                states: Arc::clone(&states),
                owners: Arc::clone(&owners),
            };
            if poison_owners {
                poison_lock(&owners);
            } else {
                poison_lock(&states);
            }
            drop(guard);
            assert!(lock_recover(&states).is_empty() && lock_recover(&owners).is_empty());
        }
    }

    #[test]
    fn reassemble_error_cleans_transfer_state() {
        let mut rng = rand_core::OsRng;
        let recv = loopback_node();
        let id_b = PeerIdentity::generate(&mut rng);
        let data = b"payload";
        let man = ChunkManifest::build("bad_root.bin".into(), data, 64 * 1024).unwrap();
        let mut sb = crate::handshake::client_handshake(
            TcpStream::connect(recv.local_addr()).unwrap(),
            &id_b,
            &mut rng,
        )
        .unwrap();
        let msg = NodeMessage::SendFileManifest { manifest: man };
        sb.send_encrypted(&serde_json::to_vec(&msg).unwrap())
            .unwrap();
        let _ = sb.recv_encrypted().unwrap();
        lock_recover(&recv.transfer_states)
            .get_mut(&(id_b.peer_id(), "bad_root.bin".into()))
            .unwrap()
            .manifest
            .root_hash = [0xFF; 32];
        let chunk = NodeMessage::SendFileChunk {
            file_name: "bad_root.bin".into(),
            chunk_index: 0,
            data: data.to_vec(),
        };
        sb.send_encrypted(&serde_json::to_vec(&chunk).unwrap())
            .unwrap();
        assert!(sb.recv_encrypted().is_err());
        assert!(recv.active_transfer_snapshots().is_empty());
        assert!(recv.completed_file_bytes("bad_root.bin").is_none());
    }

    fn for_each_poison(node: &MeshNode) {
        poison_lock(&node.lww_map);
        poison_lock(&node.or_set);
        poison_lock(&node.transfer_states);
        poison_lock(&node.transfer_owners);
        poison_lock(&node.peer_lww_digests);
        poison_lock(&node.peer_rtts);
        poison_lock(&node.trusted_peers);
    }

    #[test]
    fn poisoned_accessors_survive_mutations() {
        let (node, peer) = (loopback_node(), loopback_node());
        for_each_poison(&node);
        let ts = HlcTimestamp::new(10, 0, node.peer_id());
        node.set_lww("a".into(), "1".into(), ts);
        assert_eq!(node.get_lww("a").as_deref(), Some("1"));
        node.delete_lww("a".into(), HlcTimestamp::new(11, 0, node.peer_id()));
        let mut extra = LwwMap::new();
        extra.set("b".into(), "2".into(), ts);
        node.merge_lww(extra);
        assert_eq!(node.lww_snapshot().entries().len(), 2);
        node.insert_or_set("x".into()).unwrap();
        node.remove_or_set("x");
        let mut add = OrSet::new(peer.peer_id());
        add.insert("y".into());
        node.merge_or_set(add).unwrap();
        assert!(node.or_set_snapshot().contains(&"y".into()));
        assert!(node.peer_digest_snapshot(peer.peer_id()).is_none());
        assert!(node.peer_rtt_snapshots().is_empty());
        node.set_trusted_peers(Some(HashSet::from([peer.peer_id()])));
        assert!(node.trusted_peers().is_some());
    }

    #[test]
    fn poisoned_transfer_locks_survive_manifest_and_cleanup() {
        let (node, sender) = (loopback_node(), loopback_node());
        poison_lock(&node.transfer_states);
        poison_lock(&node.transfer_owners);
        let raw = vec![0x5Au8; 80 * 1024];
        let man = ChunkManifest::build("part.bin".into(), &raw, 64 * 1024).unwrap();
        let mut s = crate::handshake::client_handshake(
            TcpStream::connect(node.local_addr()).unwrap(),
            &sender.identity,
            &mut rand_core::OsRng,
        )
        .unwrap();
        let msg = NodeMessage::SendFileManifest { manifest: man };
        s.send_encrypted(&serde_json::to_vec(&msg).unwrap())
            .unwrap();
        let _ = s.recv_encrypted().unwrap();
        assert_eq!(node.active_transfer_snapshots().len(), 1);
        drop(s);
        for _ in 0..40 {
            if node.active_transfer_snapshots().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(node.active_transfer_snapshots().is_empty());
        sender
            .send_file_to(node.local_addr(), "ok.bin", b"ok")
            .unwrap();
        assert_eq!(
            node.completed_file_bytes("ok.bin").as_deref(),
            Some(&b"ok"[..])
        );
    }

    #[test]
    fn orset_mutation_accessors_enforce_capacity_invariant() {
        let node = loopback_node();
        for i in 0..MAX_ORSET_ENTRIES {
            node.insert_or_set(format!("e_{i}")).unwrap();
        }
        assert!(matches!(
            node.insert_or_set("overflow".into()),
            Err(NodeError::Protocol(_))
        ));
        assert_eq!(node.or_set_snapshot().record_count(), MAX_ORSET_ENTRIES);
        node.remove_or_set("e_0");
        assert!(!node.or_set_snapshot().contains(&"e_0".into()));
        assert!(matches!(
            node.insert_or_set("full".into()),
            Err(NodeError::Protocol(_))
        ));

        let remote_id = PeerIdentity::generate(&mut rand_core::OsRng).peer_id();
        let mut extra = OrSet::new(remote_id);
        extra.insert("remote".into());
        assert!(matches!(
            node.merge_or_set(extra),
            Err(NodeError::Protocol(_))
        ));

        let fresh = loopback_node();
        let mut big = OrSet::new(remote_id);
        for i in 0..=MAX_ORSET_ENTRIES {
            big.insert(format!("b_{i}"));
        }
        assert!(matches!(
            fresh.merge_or_set(big),
            Err(NodeError::Protocol(_))
        ));
        assert!(fresh.or_set_snapshot().elements().is_empty());
    }

    #[test]
    fn finish_completed_file_bypasses_byte_cap_and_releases_locks() {
        let completed = Arc::new(Mutex::new(CompletedStore::default()));
        let handler_slot: Arc<Mutex<Option<CompletedHandler>>> = Arc::new(Mutex::new(None));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (c_ref, h_ref, s_ref) = (
            Arc::clone(&completed),
            Arc::clone(&handler_slot),
            Arc::clone(&seen),
        );
        *lock_recover(&handler_slot) = Some(Arc::new(move |name, bytes| {
            assert!(c_ref.try_lock().is_ok());
            assert!(h_ref.try_lock().is_ok());
            s_ref.lock().unwrap().push((name.to_string(), bytes.len()));
            Ok(())
        }));
        let man = ChunkManifest::build("dummy".into(), &[], 64 * 1024).unwrap();
        let half_plus = (MAX_COMPLETED_BYTES / 2) + 1024;
        for name in ["big_a.bin", "big_b.bin"] {
            let payload = vec![0x5Au8; half_plus];
            finish_completed_file(&completed, &handler_slot, name.into(), payload, &man).unwrap();
        }
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                ("big_a.bin".into(), half_plus),
                ("big_b.bin".into(), half_plus)
            ]
        );
        assert!(lock_recover(&completed).files.is_empty());
    }

    #[test]
    fn wire_hlc_boundary_validates_max_and_rejects_poisoned_messages() {
        let p = PeerIdentity::generate(&mut rand_core::OsRng).peer_id();
        let make_msgs = |ms: u64| {
            let ts = HlcTimestamp::new(ms, u16::MAX, p);
            let mut map = LwwMap::new();
            map.set("k".into(), "v".into(), ts);
            [
                NodeMessage::SyncLwwRequest {
                    known: LwwDigest::from([("k".into(), ts)]),
                    has_more: false,
                },
                NodeMessage::SyncLwwResponse {
                    delta: map,
                    has_more: false,
                },
                NodeMessage::SyncLwwDigestResponse {
                    known: LwwDigest::from([("k".into(), ts)]),
                    has_more: false,
                },
            ]
        };
        for msg in make_msgs(MAX_WIRE_HLC_PHYSICAL_MS) {
            assert!(decode_msg(&serde_json::to_vec(&msg).unwrap()).is_ok());
        }
        for msg in make_msgs(MAX_WIRE_HLC_PHYSICAL_MS + 1) {
            assert!(matches!(
                decode_msg(&serde_json::to_vec(&msg).unwrap()),
                Err(NodeError::Protocol(_))
            ));
        }
    }
}
