//! Chunked file transfer tracking and completed file storage.

use super::{
    expect_ack, lock_recover, send_msg, MeshNode, NodeError, NodeMessage, MAX_ACTIVE_TRANSFERS,
    MAX_COMPLETED_BYTES, MAX_COMPLETED_FILES, MAX_TRANSFER_BYTES,
};
use crate::handshake::EncryptedStream;
use ghostmesh_core::identity::PeerId;
use ghostmesh_core::transfer::{ChunkManifest, TransferState};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

/// Callback invoked synchronously before acknowledging a completed file transfer.
pub type CompletedHandler = Arc<dyn Fn(&str, &[u8]) -> Result<(), NodeError> + Send + Sync>;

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

pub(super) struct PeerTransferGuard {
    pub(super) session_id: u64,
    pub(super) peer: PeerId,
    pub(super) names: HashSet<String>,
    pub(super) states: Arc<Mutex<HashMap<(PeerId, String), TransferState>>>,
    pub(super) owners: Arc<Mutex<HashMap<(PeerId, String), u64>>>,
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

pub(super) struct CompletedFile {
    pub(super) bytes: Vec<u8>,
    pub(super) chunk_count: u32,
    pub(super) root_hash: [u8; 32],
}

impl CompletedFile {
    pub(super) fn from_manifest(bytes: Vec<u8>, manifest: &ChunkManifest) -> Self {
        Self {
            bytes,
            chunk_count: u32::try_from(manifest.chunks.len()).unwrap_or(u32::MAX),
            root_hash: manifest.root_hash,
        }
    }
}

#[derive(Default)]
pub(super) struct CompletedStore {
    pub(super) files: HashMap<String, CompletedFile>,
    pub(super) order: VecDeque<String>,
}

pub(super) fn store_completed_with_limits(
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

pub(super) fn finish_completed_file(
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

pub(super) fn handle_send_file_manifest(
    session_id: u64,
    remote_peer: PeerId,
    manifest: ChunkManifest,
    transfer_guard: &mut PeerTransferGuard,
    completion: (&Mutex<CompletedStore>, &Mutex<Option<CompletedHandler>>),
) -> Result<(), NodeError> {
    manifest.validate(MAX_TRANSFER_BYTES)?;
    let name = manifest.file_name.clone();
    let key = (remote_peer, name.clone());
    if manifest.total_size == 0 {
        {
            let mut states = lock_recover(&transfer_guard.states);
            let mut owners = lock_recover(&transfer_guard.owners);
            if states.contains_key(&key) && owners.get(&key).copied() != Some(session_id) {
                return Err(NodeError::Protocol("transfer already in progress".into()));
            }
            states.remove(&key);
            owners.remove(&key);
            transfer_guard.names.remove(&name);
        }
        return finish_completed_file(completion.0, completion.1, name, Vec::new(), &manifest);
    }
    let new_state = TransferState::new(manifest)?;
    let mut states = lock_recover(&transfer_guard.states);
    let mut owners = lock_recover(&transfer_guard.owners);
    if states.contains_key(&key) && owners.get(&key).copied() != Some(session_id) {
        return Err(NodeError::Protocol("transfer already in progress".into()));
    }
    if states.len() >= MAX_ACTIVE_TRANSFERS && !states.contains_key(&key) {
        return Err(NodeError::TransferCapacityReached);
    }
    states.insert(key.clone(), new_state);
    owners.insert(key, session_id);
    transfer_guard.names.insert(name);
    Ok(())
}

pub(super) fn dispatch_transfer_message(
    session_id: u64,
    enc: &mut EncryptedStream,
    remote_peer: PeerId,
    msg: NodeMessage,
    transfer_guard: &mut PeerTransferGuard,
    completion: (
        &Arc<Mutex<CompletedStore>>,
        &Arc<Mutex<Option<CompletedHandler>>>,
    ),
) -> Result<(), NodeError> {
    match msg {
        NodeMessage::SendFileManifest { manifest } => {
            handle_send_file_manifest(
                session_id,
                remote_peer,
                manifest,
                transfer_guard,
                (completion.0, completion.1),
            )?;
        }
        NodeMessage::SendFileChunk {
            file_name,
            chunk_index,
            data,
        } => {
            if MeshNode::on_chunk(
                session_id,
                (remote_peer, &file_name, chunk_index, &data),
                &transfer_guard.states,
                &transfer_guard.owners,
                completion,
            )? {
                transfer_guard.names.remove(&file_name);
            }
        }
        _ => {}
    }
    send_msg(enc, &NodeMessage::Ack)
}

impl MeshNode {
    pub(super) fn on_chunk(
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
}
