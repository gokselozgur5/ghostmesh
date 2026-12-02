//! Chunked file transfer tracking and completed file storage.

use super::NodeError;
use ghostmesh_core::identity::PeerId;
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
