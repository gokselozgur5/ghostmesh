use crate::transfer::{ChunkManifest, TransferError};
use crate::{
    crdt::{HlcTimestamp, LwwMap, OrSet},
    identity::PeerId,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::{collections::BTreeSet, fs};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transfer manifest error: {0}")]
    Transfer(#[from] TransferError),
    #[error("path is not a directory: {0}")]
    NotADirectory(PathBuf),
    #[error("non-UTF-8 path encountered: {0}")]
    NonUtf8Path(PathBuf),
    #[error("invalid path segment in {0}")]
    InvalidPath(PathBuf),
    #[error("duplicate normalized relative path: {0}")]
    DuplicatePath(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncState {
    pub hlc: HlcTimestamp,
    pub file_hashes: LwwMap<String, String>,
    pub active_files: OrSet<String>,
}

impl SyncState {
    pub fn new(peer_id: PeerId) -> Self {
        Self {
            hlc: HlcTimestamp::new(0, 0, peer_id),
            file_hashes: LwwMap::new(),
            active_files: OrSet::new(peer_id),
        }
    }

    pub fn from_manifests(peer_id: PeerId, manifests: &[ChunkManifest], now_ms: u64) -> Self {
        let mut state = Self::new(peer_id);
        state.apply_manifests(manifests, now_ms);
        state
    }

    /// Merges remote CRDT state and advances the local HLC past all observed timestamps.
    pub fn merge(&mut self, other: &SyncState, now_ms: u64) {
        let peer = self.hlc.peer_id;
        self.file_hashes.merge(other.file_hashes.clone());
        self.active_files.merge(other.active_files.clone());
        self.hlc = self.hlc.merge(&other.hlc, now_ms, peer);
        if let Some(max_ts) = self
            .file_hashes
            .entries()
            .values()
            .map(|e| e.timestamp)
            .max()
        {
            if max_ts >= self.hlc {
                self.hlc = self.hlc.merge(&max_ts, now_ms, peer);
            }
        }
    }

    /// Advances `self.hlc` strictly past any existing entry timestamp for `key`.
    fn next_hlc_for_key(&mut self, key: &String, now_ms: u64) -> HlcTimestamp {
        let peer = self.hlc.peer_id;
        if let Some(existing) = self.file_hashes.get_entry(key) {
            if existing.timestamp >= self.hlc {
                self.hlc = self.hlc.merge(&existing.timestamp, now_ms, peer);
                return self.hlc;
            }
        }
        self.hlc = self.hlc.tick(now_ms, peer);
        self.hlc
    }

    pub fn apply_manifests(&mut self, manifests: &[ChunkManifest], now_ms: u64) {
        let present: BTreeSet<&str> = manifests.iter().map(|m| m.file_name.as_str()).collect();
        let mut to_delete = BTreeSet::new();
        for old in self.active_files.elements() {
            if !present.contains(old.as_str()) {
                self.active_files.remove(&old);
                to_delete.insert(old);
            }
        }
        for (key, entry) in self.file_hashes.entries() {
            if entry.value.is_some() && !present.contains(key.as_str()) {
                to_delete.insert(key.clone());
            }
        }
        for old in to_delete {
            let ts = self.next_hlc_for_key(&old, now_ms);
            self.file_hashes.delete(old, ts);
        }
        for m in manifests {
            let hex = blake3::Hash::from(m.root_hash).to_hex().to_string();
            if self.file_hashes.get(&m.file_name) != Some(&hex) {
                let ts = self.next_hlc_for_key(&m.file_name, now_ms);
                self.file_hashes.set(m.file_name.clone(), hex, ts);
            }
            if !self.active_files.contains(&m.file_name) {
                self.active_files.insert(m.file_name.clone());
            }
        }
    }
}

/// Default per-file byte limit enforced by [`scan_directory`] (64 MiB).
pub const MAX_SYNC_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Recursively scans `root` and builds streaming chunk manifests up to [`MAX_SYNC_FILE_BYTES`] per file.
pub fn scan_directory(root: &Path, chunk_size: usize) -> Result<Vec<ChunkManifest>, SyncError> {
    scan_directory_with_limit(root, chunk_size, MAX_SYNC_FILE_BYTES)
}

/// Recursively scans `root` and builds streaming chunk manifests bounded by `max_file_bytes` per file.
pub fn scan_directory_with_limit(
    root: &Path,
    chunk_size: usize,
    max_file_bytes: u64,
) -> Result<Vec<ChunkManifest>, SyncError> {
    if !root.is_dir() {
        return Err(SyncError::NotADirectory(root.to_path_buf()));
    }
    let mut manifests = Vec::new();
    let mut seen = BTreeSet::new();
    walk(
        root,
        root,
        chunk_size,
        max_file_bytes,
        &mut seen,
        &mut manifests,
    )?;
    manifests.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    Ok(manifests)
}

fn walk(
    root: &Path,
    dir: &Path,
    chunk: usize,
    max_file_bytes: u64,
    seen: &mut BTreeSet<String>,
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
            walk(root, &path, chunk, max_file_bytes, seen, out)?;
        } else if meta.is_file() {
            let name = normalize_relative_path(root, &path)?;
            let reader = BufReader::new(fs::File::open(&path)?);
            push_manifest(name, reader, chunk, max_file_bytes, seen, out)?;
        }
    }
    Ok(())
}

fn normalize_relative_path(root: &Path, path: &Path) -> Result<String, SyncError> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| SyncError::InvalidPath(path.to_path_buf()))?;
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(seg) => parts.push(validate_segment(seg, path)?),
            _ => return Err(SyncError::InvalidPath(path.to_path_buf())),
        }
    }
    if parts.is_empty() {
        return Err(SyncError::InvalidPath(path.to_path_buf()));
    }
    Ok(parts.join("/"))
}

fn validate_segment<'a>(seg: &'a OsStr, path: &Path) -> Result<&'a str, SyncError> {
    let s = seg
        .to_str()
        .ok_or_else(|| SyncError::NonUtf8Path(path.to_path_buf()))?;
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains('/')
        || s.contains('\\')
        || s.contains('\0')
    {
        return Err(SyncError::InvalidPath(path.to_path_buf()));
    }
    Ok(s)
}

fn push_manifest<R: Read>(
    name: String,
    reader: R,
    chunk: usize,
    max_file_bytes: u64,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<ChunkManifest>,
) -> Result<(), SyncError> {
    if !seen.insert(name.clone()) {
        return Err(SyncError::DuplicatePath(name));
    }
    out.push(ChunkManifest::build_from_reader(
        name,
        reader,
        chunk,
        max_file_bytes,
    )?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_segment_rejects_separators_and_dot_segments() {
        let p = Path::new("root/bad");
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(matches!(
                validate_segment(OsStr::new(bad), p),
                Err(SyncError::InvalidPath(_))
            ));
        }
        assert_eq!(validate_segment(OsStr::new("ok.txt"), p).unwrap(), "ok.txt");
    }

    #[cfg(unix)]
    #[test]
    fn normalize_relative_path_rejects_non_utf8_and_non_normal_components() {
        use std::os::unix::ffi::OsStrExt;
        let root = Path::new("/mesh/root");
        let non_utf8 = root.join(OsStr::from_bytes(b"bad\xff.txt"));
        assert!(matches!(
            normalize_relative_path(root, &non_utf8),
            Err(SyncError::NonUtf8Path(_))
        ));
        assert!(matches!(
            normalize_relative_path(root, Path::new("/mesh/other/a.txt")),
            Err(SyncError::InvalidPath(_))
        ));
        assert!(matches!(
            normalize_relative_path(root, &root.join("../escape.txt")),
            Err(SyncError::InvalidPath(_))
        ));
    }

    #[test]
    fn push_manifest_rejects_duplicate_without_overwriting() {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let (k, first, second) = ("a/b.txt", &b"first"[..], &b"second"[..]);
        push_manifest(k.into(), first, 1024, 64, &mut seen, &mut out).unwrap();
        let err = push_manifest(k.into(), second, 1024, 64, &mut seen, &mut out);
        assert!(matches!(err, Err(SyncError::DuplicatePath(ref p)) if p == k));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].total_size, 5);
    }
}
