//! Chunked file transfer tracking and completed file storage.

use super::NodeError;
use ghostmesh_core::identity::PeerId;
use ghostmesh_core::transfer::ChunkManifest;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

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
