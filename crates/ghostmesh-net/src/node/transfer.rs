//! Chunked file transfer tracking and completed file storage.

use super::{lock_recover, NodeError, MAX_COMPLETED_BYTES, MAX_COMPLETED_FILES};
use ghostmesh_core::identity::PeerId;
use ghostmesh_core::transfer::{ChunkManifest, TransferState};
use std::collections::{HashMap, HashSet, VecDeque};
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
