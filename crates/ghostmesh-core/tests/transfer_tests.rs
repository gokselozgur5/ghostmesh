use ghostmesh_core::transfer::{ChunkManifest, DiskTransferState, TransferError, TransferState};
use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

#[test]
fn chunking_manifest_and_reassembly() {
    let raw_data = b"Ghostmesh P2P content-addressed chunking test vector with multiple chunks.";
    let chunk_size = 16;
    let manifest =
        ChunkManifest::build("test.txt".to_string(), raw_data, chunk_size).expect("valid manifest");

    assert_eq!(manifest.chunks.len(), 5);
    let mut state = TransferState::new(manifest.clone()).expect("valid transfer state");

    // Deliver chunks out of order: 3, 1, 4, 0, 2
    let indices = [3, 1, 4, 0, 2];
    for &idx in &indices {
        let chunk_info = &manifest.chunks[idx];
        let slice =
            &raw_data[chunk_info.offset as usize..chunk_info.offset as usize + chunk_info.length];
        state
            .verify_and_store_chunk(idx, slice)
            .expect("valid chunk");
    }

    assert!(state.is_complete());
    let reassembled = state.reassemble().expect("successful reassembly");
    assert_eq!(reassembled, raw_data);
}

#[test]
fn chunk_corruption_and_incomplete_detection() {
    let raw_data = b"Integrity verification test for corrupted chunks.";
    let chunk_size = 10;
    let manifest =
        ChunkManifest::build("doc.bin".to_string(), raw_data, chunk_size).expect("valid manifest");

    let mut state = TransferState::new(manifest.clone()).expect("valid transfer state");

    // Incomplete transfer error
    assert_eq!(
        state.reassemble().unwrap_err(),
        TransferError::IncompleteTransfer(manifest.chunks.len())
    );

    // Corrupted chunk rejected
    let mut bad_chunk = vec![0u8; manifest.chunks[0].length];
    bad_chunk[0] = 0xff;
    assert_eq!(
        state.verify_and_store_chunk(0, &bad_chunk).unwrap_err(),
        TransferError::ChunkHashMismatch(0)
    );
}

#[test]
fn zero_byte_manifest_and_path_traversal_validation() {
    let zero_manifest = ChunkManifest::build("empty.bin".to_string(), b"", 1024).unwrap();
    assert_eq!(zero_manifest.total_size, 0);
    assert!(zero_manifest.chunks.is_empty());
    let zero_state = TransferState::new(zero_manifest).unwrap();
    assert!(zero_state.is_complete());
    assert_eq!(zero_state.reassemble().unwrap(), b"");

    let traversal_err = ChunkManifest::build("../secret.txt".to_string(), b"data", 1024);
    assert!(matches!(
        traversal_err,
        Err(TransferError::InvalidFileName(_))
    ));

    let abs_err = ChunkManifest::build("/etc/passwd".to_string(), b"data", 1024);
    assert!(matches!(abs_err, Err(TransferError::InvalidFileName(_))));
}

#[test]
fn multi_component_relative_path_validation() {
    assert!(ChunkManifest::build("nested/dir/file.txt".into(), b"ok", 1024).is_ok());
    assert!(ChunkManifest::build("a/b/c.bin".into(), b"", 1024).is_ok());
    let bad = [
        "", ".", "./a/b", "a/./b", "a/../b", "/root/a", "a//b", "a/", "a\0b", "a\\b",
    ];
    for case in bad {
        let err = ChunkManifest::build(case.to_string(), b"x", 1024);
        assert!(
            matches!(err, Err(TransferError::InvalidFileName(_))),
            "{case:?}"
        );
    }
}

struct DripReader<'a>(&'a [u8], usize, bool);

impl Read for DripReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.2 && !self.0.is_empty() {
            self.2 = true;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let n = self.0.len().min(buf.len()).min(self.1);
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

#[test]
fn build_from_reader_matches_build_across_chunk_layouts() {
    let cases: &[(&[u8], usize)] = &[
        (b"", 16),
        (b"", 0),
        (b"hello", 16),
        (b"0123456789abcdef", 16),
        (b"0123456789abcdef0123456789abcdef", 16),
        (b"streaming-non-aligned-tail-payload-check-12345", 16),
    ];
    for &(data, chunk_size) in cases {
        let expected = ChunkManifest::build("parity.bin".into(), data, chunk_size).unwrap();
        let streamed =
            ChunkManifest::build_from_reader("parity.bin", Cursor::new(data), chunk_size, u64::MAX)
                .unwrap();
        assert_eq!(streamed, expected);

        let dripped = ChunkManifest::build_from_reader(
            "parity.bin",
            DripReader(data, 3, false),
            chunk_size,
            u64::MAX,
        )
        .unwrap();
        assert_eq!(dripped, expected);
    }
}

#[test]
fn build_from_reader_large_chunks_and_exact_limit_succeed() {
    let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    let chunk_size = 128 * 1024;
    let expected = ChunkManifest::build("large.bin".into(), &payload, chunk_size).unwrap();
    let streamed = ChunkManifest::build_from_reader(
        "large.bin",
        Cursor::new(&payload),
        chunk_size,
        payload.len() as u64,
    )
    .unwrap();
    assert_eq!(streamed, expected);

    let empty = ChunkManifest::build_from_reader("empty.bin", Cursor::new(b""), 64, 0).unwrap();
    assert_eq!(empty.total_size, 0);
}

struct CountingRepeat<'a>(&'a mut u64);

impl Read for CountingRepeat<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        buf.fill(0xAB);
        *self.0 += buf.len() as u64;
        Ok(buf.len())
    }
}

struct FailingReader;

impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("disk failure"))
    }
}

#[test]
fn build_from_reader_enforces_limit_and_error_paths() {
    let mut read_bytes = 0;
    let err =
        ChunkManifest::build_from_reader("big.bin", CountingRepeat(&mut read_bytes), 256, 1024)
            .unwrap_err();
    assert_eq!(err, TransferError::SizeExceedsLimit(1025, 1024));
    assert_eq!(read_bytes, 1025);

    let mut zero_read = 0;
    let err = ChunkManifest::build_from_reader("one.bin", CountingRepeat(&mut zero_read), 64, 0)
        .unwrap_err();
    assert_eq!(err, TransferError::SizeExceedsLimit(1, 0));
    assert_eq!(zero_read, 1);

    let mut bad_name_reads = 0;
    let err = ChunkManifest::build_from_reader(
        "../escape.bin",
        CountingRepeat(&mut bad_name_reads),
        64,
        1024,
    );
    assert!(matches!(err, Err(TransferError::InvalidFileName(_))));
    assert_eq!(bad_name_reads, 0);

    let io_err = ChunkManifest::build_from_reader("io.bin", FailingReader, 64, 1024).unwrap_err();
    assert!(matches!(io_err, TransferError::Io(_)));
}

#[test]
fn validate_rejects_root_hash_mismatch_and_invalid_chunk_sizes() {
    let mut bad_root = ChunkManifest::build("a.bin".into(), b"hello world", 4).unwrap();
    bad_root.root_hash[0] ^= 0xff;
    assert_eq!(
        bad_root.validate(u64::MAX),
        Err(TransferError::RootHashMismatch)
    );

    let mut bad_chunk_hash = ChunkManifest::build("a.bin".into(), b"hello world", 4).unwrap();
    bad_chunk_hash.chunks[0].hash[0] ^= 0xff;
    assert_eq!(
        bad_chunk_hash.validate(u64::MAX),
        Err(TransferError::RootHashMismatch)
    );

    let mut zero_cs_empty = ChunkManifest::build("empty.bin".into(), b"", 16).unwrap();
    zero_cs_empty.chunk_size = 0;
    assert!(zero_cs_empty.validate(u64::MAX).is_err());

    let mut zero_cs_nonempty = ChunkManifest::build("a.bin".into(), b"abcd", 4).unwrap();
    zero_cs_nonempty.chunk_size = 0;
    assert!(zero_cs_nonempty.validate(u64::MAX).is_err());

    let mut oversized = ChunkManifest::build("a.bin".into(), b"abcd", 4).unwrap();
    oversized.chunk_size = 3;
    assert_eq!(
        oversized.validate(u64::MAX),
        Err(TransferError::CorruptChunkList)
    );

    let mut short_non_final = ChunkManifest::build("a.bin".into(), b"abcdef", 4).unwrap();
    short_non_final.chunk_size = 5;
    assert_eq!(
        short_non_final.validate(u64::MAX),
        Err(TransferError::CorruptChunkList)
    );

    let mut zero_len = ChunkManifest::build("a.bin".into(), b"abcd", 4).unwrap();
    zero_len.chunks[0].length = 0;
    assert_eq!(
        zero_len.validate(u64::MAX),
        Err(TransferError::CorruptChunkList)
    );
}

fn temp_sink_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("ghostmesh_disk_{}_{tag}.bin", std::process::id()))
}

#[test]
fn disk_transfer_state_out_of_order_duplicates_and_parity() {
    let raw = b"Ghostmesh disk transfer test payload spanning five distinct chunks!!";
    let manifest = ChunkManifest::build("out.bin".into(), raw, 16).unwrap();
    assert_eq!(manifest.chunks.len(), 5);
    let path = temp_sink_path("ooo");
    let _ = fs::remove_file(&path);
    let mut state = DiskTransferState::create(manifest.clone(), &path).unwrap();
    assert_eq!(state.missing_chunks(), vec![0, 1, 2, 3, 4]);
    for idx in [3usize, 1, 4, 0, 1, 2, 3] {
        let c = &manifest.chunks[idx];
        let slice = &raw[c.offset as usize..c.offset as usize + c.length];
        state.verify_and_store_chunk(idx, slice).unwrap();
        assert!(state.is_chunk_received(idx));
    }
    assert!(state.is_complete());
    assert!(state.missing_chunks().is_empty());
    assert_eq!(state.finalize_and_verify().unwrap(), manifest.root_hash);
    assert_eq!(fs::read(&path).unwrap(), raw);
    let _ = fs::remove_file(&path);
}

#[test]
fn disk_transfer_state_rejects_corrupt_and_out_of_bounds_chunks() {
    let raw = b"Disk rejection check across multiple chunks.";
    let manifest = ChunkManifest::build("bad.bin".into(), raw, 16).unwrap();
    let mut state = DiskTransferState::new(manifest.clone(), Cursor::new(Vec::new())).unwrap();
    let slice0 = &raw[..manifest.chunks[0].length];
    state.verify_and_store_chunk(0, slice0).unwrap();
    assert_eq!(state.missing_chunks(), vec![1, 2]);
    let mut corrupt = slice0.to_vec();
    corrupt[0] ^= 0xff;
    assert_eq!(
        state.verify_and_store_chunk(0, &corrupt),
        Err(TransferError::ChunkHashMismatch(0))
    );
    assert_eq!(
        state.verify_and_store_chunk(1, &[0u8; 3]),
        Err(TransferError::ChunkHashMismatch(1))
    );
    assert!(!state.is_chunk_received(1));
    assert_eq!(
        state.verify_and_store_chunk(9, slice0),
        Err(TransferError::IndexOutOfBounds(9, 3))
    );
    assert_eq!(state.sink().get_ref().as_slice(), slice0);
}

#[test]
fn disk_transfer_state_detects_incomplete_tamper_and_root_mismatch() {
    let raw = b"Verification catches incomplete, tampered, and bad root!";
    let manifest = ChunkManifest::build("verify.bin".into(), raw, 16).unwrap();
    let path = temp_sink_path("tamper");
    let _ = fs::remove_file(&path);
    let mut state = DiskTransferState::create(manifest.clone(), &path).unwrap();
    for c in &manifest.chunks[..manifest.chunks.len() - 1] {
        state
            .verify_and_store_chunk(
                c.index,
                &raw[c.offset as usize..c.offset as usize + c.length],
            )
            .unwrap();
    }
    assert_eq!(
        state.finalize_and_verify(),
        Err(TransferError::IncompleteTransfer(1))
    );
    let last = manifest.chunks.last().unwrap();
    state
        .verify_and_store_chunk(last.index, &raw[last.offset as usize..])
        .unwrap();
    state.manifest.root_hash[0] ^= 0xff;
    assert_eq!(
        state.finalize_and_verify(),
        Err(TransferError::RootHashMismatch)
    );
    state.manifest.root_hash = manifest.root_hash;
    let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.seek(SeekFrom::Start(20)).unwrap();
    f.write_all(&[raw[20] ^ 0xff]).unwrap();
    assert_eq!(
        state.finalize_and_verify(),
        Err(TransferError::ChunkHashMismatch(1))
    );
    f.set_len(raw.len() as u64 + 1).unwrap();
    assert!(matches!(
        state.finalize_and_verify(),
        Err(TransferError::Io(_))
    ));
    let _ = fs::remove_file(&path);
}

#[test]
fn disk_transfer_state_zero_byte_and_large_streaming_parity() {
    let empty_m = ChunkManifest::build("empty.bin".into(), b"", 64).unwrap();
    let mut empty_s = DiskTransferState::new(empty_m.clone(), Cursor::new(Vec::new())).unwrap();
    assert!(empty_s.is_complete());
    assert_eq!(empty_s.finalize_and_verify().unwrap(), empty_m.root_hash);
    assert!(empty_s.into_sink().into_inner().is_empty());

    let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    let manifest = ChunkManifest::build("big.bin".into(), &payload, 96 * 1024).unwrap();
    let mut state = DiskTransferState::new(manifest.clone(), Cursor::new(Vec::new())).unwrap();
    for c in manifest.chunks.iter().rev() {
        let end = c.offset as usize + c.length;
        state
            .verify_and_store_chunk(c.index, &payload[c.offset as usize..end])
            .unwrap();
    }
    assert_eq!(state.finalize_and_verify().unwrap(), manifest.root_hash);
    assert_eq!(state.into_sink().into_inner(), payload);
}

#[test]
fn chunk_manifest_normalizes_zero_chunk_size() {
    let m = ChunkManifest::build("ok.bin".into(), b"abc", 0).unwrap();
    assert!(m.chunk_size > 0);
    assert_eq!(m.chunks.len(), 1);
}

#[test]
fn disk_transfer_state_rejects_incomplete_finalize_and_out_of_range_chunk() {
    let payload = b"abcdefgh";
    let manifest = ChunkManifest::build("part.bin".into(), payload, 4).unwrap();
    let mut state = DiskTransferState::new(manifest, Cursor::new(Vec::new())).unwrap();

    state.verify_and_store_chunk(0, b"abcd").unwrap();
    assert!(!state.is_complete());
    assert_eq!(
        state.finalize_and_verify(),
        Err(TransferError::IncompleteTransfer(1))
    );
    assert_eq!(
        state.verify_and_store_chunk(99, b"abcd"),
        Err(TransferError::IndexOutOfBounds(99, 2))
    );
}

#[test]
fn chunk_manifest_rejects_zero_chunk_size() {
    assert_eq!(
        ChunkManifest::build("zero.bin".into(), b"data", 0),
        Err(TransferError::InvalidChunkSize)
    );
}

#[test]
fn disk_transfer_state_duplicate_chunk_is_idempotent() {
    let payload = b"abcdefgh";
    let manifest = ChunkManifest::build("dup.bin".into(), payload, 4).unwrap();
    let mut state = DiskTransferState::new(manifest, Cursor::new(Vec::new())).unwrap();

    state.verify_and_store_chunk(0, b"abcd").unwrap();
    state.verify_and_store_chunk(0, b"abcd").unwrap();
    state.verify_and_store_chunk(1, b"efgh").unwrap();

    assert!(state.is_complete());
    assert!(state.finalize_and_verify().is_ok());
}

#[test]
fn disk_transfer_state_rejects_corrupted_chunk_hash() {
    let payload = b"abcdefgh";
    let manifest = ChunkManifest::build("bad.bin".into(), payload, 4).unwrap();
    let mut state = DiskTransferState::new(manifest, Cursor::new(Vec::new())).unwrap();

    assert_eq!(
        state.verify_and_store_chunk(0, b"XXXX"),
        Err(TransferError::ChunkHashMismatch(0))
    );
    assert!(!state.is_complete());
}

#[test]
fn disk_transfer_state_completes_out_of_order_chunks() {
    let payload = b"abcdefgh";
    let manifest = ChunkManifest::build("ooo.bin".into(), payload, 4).unwrap();
    let mut state = DiskTransferState::new(manifest, Cursor::new(Vec::new())).unwrap();

    state.verify_and_store_chunk(1, b"efgh").unwrap();
    assert!(!state.is_complete());
    state.verify_and_store_chunk(0, b"abcd").unwrap();

    assert!(state.is_complete());
    assert!(state.finalize_and_verify().is_ok());
}
