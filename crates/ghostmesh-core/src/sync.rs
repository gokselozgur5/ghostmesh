use crate::transfer::{ChunkManifest, TransferError};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transfer manifest error: {0}")]
    Transfer(#[from] TransferError),
    #[error("path is not a directory: {0}")]
    NotADirectory(PathBuf),
}

pub fn scan_directory(root: &Path, chunk_size: usize) -> Result<Vec<ChunkManifest>, SyncError> {
    if !root.is_dir() {
        return Err(SyncError::NotADirectory(root.to_path_buf()));
    }
    let mut manifests = Vec::new();
    walk(root, root, chunk_size, &mut manifests)?;
    manifests.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    Ok(manifests)
}

fn walk(
    root: &Path,
    dir: &Path,
    chunk: usize,
    out: &mut Vec<ChunkManifest>,
) -> Result<(), SyncError> {
    let mut entries = fs::read_dir(dir)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        // symlink_metadata reports false for both is_dir and is_file on symlinks.
        if meta.is_dir() {
            walk(root, &path, chunk, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let name = rel.to_string_lossy().replace('\\', "/");
            out.push(ChunkManifest::build(name, &fs::read(&path)?, chunk)?);
        }
    }
    Ok(())
}
