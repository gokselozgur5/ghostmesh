use super::manifest::{ChunkInfo, ChunkManifest, TransferError};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct TransferState {
    pub manifest: ChunkManifest,
    received_mask: Vec<bool>,
    stored_chunks: Vec<Option<Vec<u8>>>,
}

impl TransferState {
    pub fn new(manifest: ChunkManifest) -> Result<Self, TransferError> {
        manifest.validate(u64::MAX)?;
        let count = manifest.chunks.len();
        Ok(Self {
            manifest,
            received_mask: vec![false; count],
            stored_chunks: vec![None; count],
        })
    }

    pub fn is_chunk_received(&self, index: usize) -> bool {
        self.received_mask.get(index).copied().unwrap_or(false)
    }

    pub fn missing_chunks(&self) -> Vec<usize> {
        missing_indices(&self.received_mask)
    }

    pub fn is_complete(&self) -> bool {
        self.received_mask.iter().all(|&r| r)
    }

    pub fn verify_and_store_chunk(
        &mut self,
        index: usize,
        chunk_data: &[u8],
    ) -> Result<(), TransferError> {
        verify_chunk_payload(&self.manifest, index, chunk_data)?;
        self.stored_chunks[index] = Some(chunk_data.to_vec());
        self.received_mask[index] = true;
        Ok(())
    }

    pub fn reassemble(&self) -> Result<Vec<u8>, TransferError> {
        let missing = self.missing_chunks();
        if !missing.is_empty() {
            return Err(TransferError::IncompleteTransfer(missing.len()));
        }

        let total_len = usize::try_from(self.manifest.total_size).map_err(|_| {
            TransferError::SizeExceedsLimit(self.manifest.total_size, usize::MAX as u64)
        })?;
        let mut output = Vec::with_capacity(total_len);
        let mut root_hasher = blake3::Hasher::new();

        for chunk_opt in &self.stored_chunks {
            let chunk = chunk_opt
                .as_ref()
                .ok_or(TransferError::IncompleteTransfer(1))?;
            let h = *blake3::hash(chunk).as_bytes();
            root_hasher.update(&h);
            output.extend_from_slice(chunk);
        }

        if *root_hasher.finalize().as_bytes() != self.manifest.root_hash {
            return Err(TransferError::RootHashMismatch);
        }

        Ok(output)
    }
}

/// Streaming sink-backed transfer state writing verified chunks at offset.
#[derive(Debug)]
pub struct DiskTransferState<S = File> {
    pub manifest: ChunkManifest,
    received_mask: Vec<bool>,
    sink: S,
}

impl DiskTransferState<File> {
    /// Creates or truncates `path` and prepares a disk-backed transfer state.
    pub fn create(manifest: ChunkManifest, path: impl AsRef<Path>) -> Result<Self, TransferError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        Self::new(manifest, file)
    }
}

impl<S: Read + Write + Seek> DiskTransferState<S> {
    /// Wraps a seekable sink for bounded-memory chunk reassembly.
    pub fn new(manifest: ChunkManifest, sink: S) -> Result<Self, TransferError> {
        manifest.validate(u64::MAX)?;
        let count = manifest.chunks.len();
        Ok(Self {
            manifest,
            received_mask: vec![false; count],
            sink,
        })
    }

    pub fn is_chunk_received(&self, index: usize) -> bool {
        self.received_mask.get(index).copied().unwrap_or(false)
    }

    pub fn missing_chunks(&self) -> Vec<usize> {
        missing_indices(&self.received_mask)
    }

    pub fn is_complete(&self) -> bool {
        self.received_mask.iter().all(|&r| r)
    }

    /// Verifies `chunk_data` against BLAKE3 metadata and writes it directly at its file offset.
    pub fn verify_and_store_chunk(
        &mut self,
        index: usize,
        chunk_data: &[u8],
    ) -> Result<(), TransferError> {
        let offset = verify_chunk_payload(&self.manifest, index, chunk_data)?.offset;
        if self.received_mask[index] {
            return Ok(());
        }
        self.sink.seek(SeekFrom::Start(offset))?;
        self.sink.write_all(chunk_data)?;
        self.received_mask[index] = true;
        Ok(())
    }

    /// Streams written chunks in bounded memory and verifies `root_hash`.
    pub fn finalize_and_verify(&mut self) -> Result<[u8; 32], TransferError> {
        let missing = self.received_mask.iter().filter(|&&r| !r).count();
        if missing > 0 {
            return Err(TransferError::IncompleteTransfer(missing));
        }
        self.sink.flush()?;
        let len = self.sink.seek(SeekFrom::End(0))?;
        if len != self.manifest.total_size {
            return Err(TransferError::Io(format!(
                "sink size {len} != {}",
                self.manifest.total_size
            )));
        }
        self.sink.seek(SeekFrom::Start(0))?;
        let mut root = blake3::Hasher::new();
        for chunk in &self.manifest.chunks {
            root.update(&hash_sink_chunk(&mut self.sink, chunk)?);
        }
        let digest = *root.finalize().as_bytes();
        (digest == self.manifest.root_hash)
            .then_some(digest)
            .ok_or(TransferError::RootHashMismatch)
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    pub fn into_sink(self) -> S {
        self.sink
    }
}

fn missing_indices(mask: &[bool]) -> Vec<usize> {
    mask.iter()
        .enumerate()
        .filter_map(|(idx, &rec)| (!rec).then_some(idx))
        .collect()
}

fn verify_chunk_payload<'a>(
    manifest: &'a ChunkManifest,
    index: usize,
    chunk_data: &[u8],
) -> Result<&'a ChunkInfo, TransferError> {
    let expected = manifest
        .chunks
        .get(index)
        .ok_or(TransferError::IndexOutOfBounds(
            index,
            manifest.chunks.len(),
        ))?;
    if chunk_data.len() != expected.length || *blake3::hash(chunk_data).as_bytes() != expected.hash
    {
        return Err(TransferError::ChunkHashMismatch(index));
    }
    Ok(expected)
}

fn hash_sink_chunk<R: Read>(reader: &mut R, chunk: &ChunkInfo) -> Result<[u8; 32], TransferError> {
    let mut hasher = blake3::Hasher::new();
    let copied = io::copy(&mut reader.take(chunk.length as u64), &mut hasher)?;
    if copied != chunk.length as u64 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    let hash = *hasher.finalize().as_bytes();
    (hash == chunk.hash)
        .then_some(hash)
        .ok_or(TransferError::ChunkHashMismatch(chunk.index))
}
