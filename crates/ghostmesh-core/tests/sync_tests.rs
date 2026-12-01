use ghostmesh_core::{scan_directory, PeerId, SyncError, SyncState, DEFAULT_CHUNK_SIZE};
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
