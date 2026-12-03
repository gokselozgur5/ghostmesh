use ghostmesh_core::{
    scan_directory, sync::scan_directory_with_limit, ChunkManifest, HlcTimestamp, PeerId,
    SyncError, SyncState, TransferError, DEFAULT_CHUNK_SIZE,
};
use std::fs;
use std::path::PathBuf;

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ghostmesh_sync_{}_{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn scan_directory_deterministic_and_skips_symlinks() {
    let d1 = temp_root("det1");
    let d2 = temp_root("det2");
    fs::create_dir_all(d1.join("sub")).unwrap();
    fs::create_dir_all(d2.join("sub")).unwrap();
    fs::write(d1.join("sub/b.txt"), b"bravo").unwrap();
    fs::write(d1.join("a.txt"), b"alpha").unwrap();
    fs::write(d2.join("a.txt"), b"alpha").unwrap();
    fs::write(d2.join("sub/b.txt"), b"bravo").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(d1.join("a.txt"), d1.join("link.txt")).unwrap();

    let m1 = scan_directory(&d1, DEFAULT_CHUNK_SIZE).unwrap();
    let m2 = scan_directory(&d2, DEFAULT_CHUNK_SIZE).unwrap();
    assert_eq!(m1, m2);
    assert_eq!(
        m1.iter().map(|m| m.file_name.as_str()).collect::<Vec<_>>(),
        vec!["a.txt", "sub/b.txt"]
    );
    assert!(matches!(
        scan_directory(&d1.join("a.txt"), DEFAULT_CHUNK_SIZE),
        Err(SyncError::NotADirectory(_))
    ));
    let _ = fs::remove_dir_all(&d1);
    let _ = fs::remove_dir_all(&d2);
}

#[test]
fn sync_state_builds_updates_and_tombstones() {
    let dir = temp_root("crdt");
    fs::write(dir.join("keep.txt"), b"v1").unwrap();
    fs::write(dir.join("drop.txt"), b"old").unwrap();
    let m1 = scan_directory(&dir, 1024).unwrap();
    let mut state = SyncState::from_manifests(PeerId([7u8; 32]), &m1, 1000);
    let hlc_after_build = state.hlc;
    state.apply_manifests(&m1, 1500);
    assert_eq!(state.hlc, hlc_after_build);
    assert!(state.active_files.contains(&"drop.txt".to_string()));

    fs::write(dir.join("keep.txt"), b"v2").unwrap();
    fs::write(dir.join("add.txt"), b"new").unwrap();
    fs::remove_file(dir.join("drop.txt")).unwrap();
    let m2 = scan_directory(&dir, 1024).unwrap();
    state.apply_manifests(&m2, 2000);
    assert_eq!(state.file_hashes.get(&"drop.txt".to_string()), None);
    assert!(!state.active_files.contains(&"drop.txt".to_string()));
    assert_eq!(
        state.file_hashes.get(&"keep.txt".to_string()),
        Some(&blake3::Hash::from(m2[1].root_hash).to_hex().to_string())
    );
    assert_ne!(m1[1].root_hash, m2[1].root_hash);
    assert!(state.active_files.contains(&"add.txt".to_string()));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_manifests_preserves_hlc_causality_and_tombstones_orphans() {
    let p_a = PeerId([1u8; 32]);
    let p_b = PeerId([2u8; 32]);
    let remote_m = vec![ChunkManifest::build("remote.txt".into(), b"v1", 1024).unwrap()];
    let mut remote = SyncState::from_manifests(p_b, &remote_m, 5000);
    let mut local = SyncState::new(p_a);
    local.file_hashes.merge(remote.file_hashes.clone());
    local.active_files.merge(remote.active_files.clone());

    // Post-merge deletion with local clock behind remote timestamp.
    local.apply_manifests(&[], 2000);
    assert!(!local.active_files.contains(&"remote.txt".to_string()));
    assert_eq!(local.file_hashes.get(&"remote.txt".to_string()), None);

    // File recreation over remote tombstone at higher HLC.
    remote.apply_manifests(&[], 6000);
    let mut recreated = SyncState::new(p_a);
    recreated.file_hashes.merge(remote.file_hashes.clone());
    recreated.apply_manifests(&remote_m, 2000);
    assert!(recreated.active_files.contains(&"remote.txt".to_string()));
    assert!(recreated
        .file_hashes
        .get(&"remote.txt".to_string())
        .is_some());

    // Live file_hashes key missing from active_files and manifests must tombstone.
    let mut orphan = SyncState::new(p_a);
    orphan.file_hashes.set(
        "orphan.txt".into(),
        "abc".into(),
        HlcTimestamp::new(4000, 0, p_b),
    );
    orphan.apply_manifests(&[], 1000);
    assert_eq!(orphan.file_hashes.get(&"orphan.txt".to_string()), None);
}

#[test]
fn sync_state_merge_handles_skew_deletion_and_recreation() {
    let p_a = PeerId([1u8; 32]);
    let p_b = PeerId([2u8; 32]);
    let p_c = PeerId([3u8; 32]);
    let file_m = vec![ChunkManifest::build("note.txt".into(), b"data", 1024).unwrap()];
    let mut remote = SyncState::from_manifests(p_b, &file_m, 5000);
    let skewed_ts = HlcTimestamp::new(9000, 3, p_c);
    remote
        .file_hashes
        .set("skew.txt".into(), "h1".into(), skewed_ts);
    remote.active_files.insert("skew.txt".into());

    let mut local = SyncState::new(p_a);
    local.merge(&remote, 1000);
    assert!(local.hlc > skewed_ts);
    assert!(local.active_files.contains(&"note.txt".to_string()));
    assert!(local.active_files.contains(&"skew.txt".to_string()));

    // Delete locally under backward clock skew and propagate back to remote.
    local.apply_manifests(&[], 1000);
    let stable_hlc = local.hlc;
    local.apply_manifests(&[], 1000);
    assert_eq!(local.hlc, stable_hlc);
    remote.merge(&local, 1000);
    assert_eq!(remote.file_hashes.get(&"note.txt".to_string()), None);
    assert!(!remote.active_files.contains(&"note.txt".to_string()));

    // Recreate note.txt on local over the converged tombstone under clock skew.
    local.apply_manifests(&file_m, 1500);
    remote.merge(&local, 1500);
    assert!(remote.active_files.contains(&"note.txt".to_string()));
    assert!(remote.file_hashes.get(&"note.txt".to_string()).is_some());
}

#[cfg(unix)]
#[test]
fn scan_directory_rejects_backslash_and_colliding_paths() {
    let dir = temp_root("backslash_collision");
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/file.txt"), b"nested").unwrap();
    fs::write(dir.join("sub\\file.txt"), b"backslash").unwrap();
    assert!(matches!(
        scan_directory(&dir, DEFAULT_CHUNK_SIZE),
        Err(SyncError::InvalidPath(_))
    ));

    let single = temp_root("backslash_single");
    fs::write(single.join("a\\b.txt"), b"backslash").unwrap();
    assert!(matches!(
        scan_directory(&single, DEFAULT_CHUNK_SIZE),
        Err(SyncError::InvalidPath(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&single);
}

#[cfg(unix)]
#[test]
fn scan_directory_rejects_non_utf8_filenames() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = temp_root("non_utf8");
    let bad1 = dir.join(OsStr::from_bytes(b"bad\xff.txt"));
    let bad2 = dir.join(OsStr::from_bytes(b"bad\xfe.txt"));
    if fs::write(&bad1, b"one").is_err() || fs::write(&bad2, b"two").is_err() {
        let _ = fs::remove_dir_all(&dir);
        if cfg!(target_os = "macos") {
            return;
        }
        panic!("filesystem rejected non-UTF-8 test filename");
    }
    assert!(matches!(
        scan_directory(&dir, DEFAULT_CHUNK_SIZE),
        Err(SyncError::NonUtf8Path(_))
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_directory_streams_manifests_with_build_parity() {
    let dir = temp_root("stream_parity");
    fs::create_dir_all(dir.join("sub")).unwrap();
    let multi: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
    let files: &[(&str, &[u8])] = &[
        ("empty.bin", b""),
        ("small.txt", b"stream"),
        ("sub/multi.bin", &multi),
    ];
    for &(rel, data) in files {
        fs::write(dir.join(rel), data).unwrap();
    }
    let expected: Vec<_> = files
        .iter()
        .map(|&(rel, data)| ChunkManifest::build(rel.into(), data, DEFAULT_CHUNK_SIZE).unwrap())
        .collect();
    assert_eq!(scan_directory(&dir, DEFAULT_CHUNK_SIZE).unwrap(), expected);
    assert_eq!(
        scan_directory_with_limit(&dir, DEFAULT_CHUNK_SIZE, multi.len() as u64).unwrap(),
        expected
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_directory_with_limit_rejects_oversized_files() {
    let dir = temp_root("limit_reject");
    fs::write(dir.join("empty.bin"), b"").unwrap();
    assert_eq!(scan_directory_with_limit(&dir, 64, 0).unwrap().len(), 1);
    fs::write(dir.join("exact.bin"), [0xAA; 16]).unwrap();
    assert_eq!(scan_directory_with_limit(&dir, 8, 16).unwrap().len(), 2);

    fs::write(dir.join("too_big.bin"), [0xBB; 17]).unwrap();
    let err = scan_directory_with_limit(&dir, 8, 16).unwrap_err();
    assert!(matches!(
        err,
        SyncError::Transfer(TransferError::SizeExceedsLimit(17, 16))
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sync_state_saturates_without_wrapping_at_u64_max() {
    let (p_a, p_b) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let file_m = vec![ChunkManifest::build("edge.txt".into(), b"data", 1024).unwrap()];
    let mut local = SyncState::new(p_a);
    local.hlc = HlcTimestamp::new(u64::MAX, u16::MAX, p_a);
    local.apply_manifests(&file_m, u64::MAX);
    assert_eq!(local.hlc.physical_ms, u64::MAX);
    assert_eq!(local.hlc.logical, u16::MAX);

    let mut remote = SyncState::new(p_b);
    remote.hlc = HlcTimestamp::new(u64::MAX, u16::MAX, p_b);
    local.merge(&remote, u64::MAX);
    assert_eq!(local.hlc.physical_ms, u64::MAX);
    assert_eq!(local.hlc.logical, u16::MAX);
    assert!(local.hlc >= remote.hlc);
}

#[test]
fn sync_state_merge_is_idempotent_on_empty_and_identical_states() {
    let p_a = PeerId([1u8; 32]);
    let manifests = vec![ChunkManifest::build("a.txt".into(), b"hello", 64).unwrap()];
    let mut s1 = SyncState::from_manifests(p_a, &manifests, 1_000);
    let s2 = s1.clone();

    s1.merge(&s2, 1_000);
    assert!(s1.active_files.contains(&"a.txt".to_string()));
    assert_eq!(s1.file_hashes.get(&"a.txt".to_string()), s2.file_hashes.get(&"a.txt".to_string()));

    let mut empty = SyncState::new(p_a);
    let empty_clone = empty.clone();
    empty.merge(&empty_clone, 500);
    assert_eq!(empty.active_files.record_count(), 0);
}

#[test]
fn sync_state_from_empty_manifests_has_zero_records() {
    let p_a = PeerId([3u8; 32]);
    let state = SyncState::from_manifests(p_a, &[], 1_000);
    assert_eq!(state.active_files.record_count(), 0);
}

#[test]
fn sync_state_disjoint_peer_merge_unions_files() {
    let (p_a, p_b) = (PeerId([4u8; 32]), PeerId([5u8; 32]));
    let m_a = vec![ChunkManifest::build("alpha.txt".into(), b"aaa", 64).unwrap()];
    let m_b = vec![ChunkManifest::build("beta.txt".into(), b"bbb", 64).unwrap()];
    let mut s_a = SyncState::from_manifests(p_a, &m_a, 1_000);
    let s_b = SyncState::from_manifests(p_b, &m_b, 1_100);

    s_a.merge(&s_b, 1_200);
    assert!(s_a.active_files.contains(&"alpha.txt".to_string()));
    assert!(s_a.active_files.contains(&"beta.txt".to_string()));
}

#[test]
fn sync_state_merge_is_commutative_on_file_hashes() {
    let (p_a, p_b) = (PeerId([6u8; 32]), PeerId([7u8; 32]));
    let m_a = vec![ChunkManifest::build("doc.txt".into(), b"v1", 64).unwrap()];
    let m_b = vec![ChunkManifest::build("doc.txt".into(), b"v2", 64).unwrap()];
    let mut ab = SyncState::from_manifests(p_a, &m_a, 1_000);
    let mut ba = SyncState::from_manifests(p_b, &m_b, 2_000);
    let s_a_orig = ab.clone();
    let s_b_orig = ba.clone();

    ab.merge(&s_b_orig, 3_000);
    ba.merge(&s_a_orig, 3_000);
    assert_eq!(ab.file_hashes.get(&"doc.txt".to_string()), ba.file_hashes.get(&"doc.txt".to_string()));
}

#[test]
fn sync_state_apply_manifests_updates_hash_on_overwrite() {
    let p_a = PeerId([8u8; 32]);
    let m1 = vec![ChunkManifest::build("note.txt".into(), b"first", 64).unwrap()];
    let m2 = vec![ChunkManifest::build("note.txt".into(), b"second", 64).unwrap()];
    let mut state = SyncState::from_manifests(p_a, &m1, 1_000);
    let first_hash = state.file_hashes.get(&"note.txt".to_string()).cloned();

    state.apply_manifests(&m2, 2_000);
    let second_hash = state.file_hashes.get(&"note.txt".to_string()).cloned();
    assert_ne!(first_hash, second_hash);
}
