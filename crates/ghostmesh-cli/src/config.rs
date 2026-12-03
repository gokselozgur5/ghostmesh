use ghostmesh_core::identity::{PeerId, PeerIdentity};
use rand_core::OsRng;
use std::collections::{BTreeSet, HashSet};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub fn config_dir() -> Result<PathBuf, String> {
    if let Ok(dir) = env::var("GHOSTMESH_CONFIG_DIR") {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    let home = env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "HOME environment variable is not set".to_string())?;
    Ok(PathBuf::from(home).join(".config").join("ghostmesh"))
}

pub fn load_identity(dir: &Path) -> Result<Option<PeerIdentity>, String> {
    let path = dir.join("identity.key");
    let lmeta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read identity: {e}")),
    };
    if lmeta.file_type().is_symlink() {
        return Err("read identity: identity.key must not be a symlink".to_string());
    }
    if !lmeta.is_file() {
        return Err("read identity: identity.key is not a regular file".to_string());
    }
    verify_private_perms(&lmeta)?;
    let mut file = fs::File::open(&path).map_err(|e| format!("read identity: {e}"))?;
    let fmeta = file.metadata().map_err(|e| format!("read identity: {e}"))?;
    if !same_file_identity(&lmeta, &fmeta) {
        return Err("read identity: identity.key changed concurrently".to_string());
    }
    verify_private_perms(&fmeta)?;
    let mut hex = String::new();
    file.read_to_string(&mut hex)
        .map_err(|e| format!("read identity: {e}"))?;
    let seed = decode_seed_hex(&hex)?;
    Ok(Some(PeerIdentity::from_seed(&seed)))
}

pub fn load_peer_id(dir: &Path) -> Result<Option<PeerId>, String> {
    load_identity(dir).map(|opt| opt.map(|id| id.peer_id()))
}

fn read_trust_store(path: &Path) -> Result<Option<BTreeSet<String>>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read trust store: {e}")),
    };
    if meta.file_type().is_symlink() {
        return Err("read trust store: trusted_peers.json must not be a symlink".to_string());
    }
    if !meta.is_file() {
        return Err("read trust store: trusted_peers.json is not a regular file".to_string());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read trust store: {e}"))?;
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|e| format!("parse trust store: {e}"))
}

pub fn load_trusted_peers(dir: &Path) -> Result<HashSet<PeerId>, String> {
    let path = dir.join("trusted_peers.json");
    let entries = read_trust_store(&path)?.ok_or_else(|| {
        format!(
            "trust store not found at {}: run `ghostmesh trust <peer_id>` or pass --allow-untrusted",
            path.display()
        )
    })?;
    entries
        .iter()
        .map(|hex| {
            PeerId::from_hex(hex).map_err(|e| format!("invalid peer_id in trust store: {e}"))
        })
        .collect()
}

pub fn init_identity(dir: &Path, force: bool) -> Result<(PeerId, bool), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create config dir: {e}"))?;
    let key_path = dir.join("identity.key");
    if !force {
        if let Some(existing) = load_identity(dir)? {
            return Ok((existing.peer_id(), false));
        }
    }
    let mut rng = OsRng;
    let id = PeerIdentity::generate(&mut rng);
    let hex: String = id.seed_bytes().iter().map(|b| format!("{b:02x}")).collect();
    write_private_atomic(
        dir,
        &key_path,
        "write identity",
        "identity.key",
        &format!("{hex}\n"),
    )?;
    Ok((id.peer_id(), true))
}

pub fn trust_peer(dir: &Path, peer_hex: &str) -> Result<bool, String> {
    let peer_id = PeerId::from_hex(peer_hex).map_err(|e| format!("invalid peer_id: {e}"))?;
    fs::create_dir_all(dir).map_err(|e| format!("create config dir: {e}"))?;
    let path = dir.join("trusted_peers.json");
    let mut peers = read_trust_store(&path)?.unwrap_or_default();
    let inserted = peers.insert(peer_id.to_hex());
    let json =
        serde_json::to_string_pretty(&peers).map_err(|e| format!("encode trust store: {e}"))?;
    fs::write(&path, format!("{json}\n")).map_err(|e| format!("write trust store: {e}"))?;
    Ok(inserted)
}

pub fn untrust_peer(dir: &Path, peer_hex: &str) -> Result<bool, String> {
    let peer_id = PeerId::from_hex(peer_hex).map_err(|e| format!("invalid peer_id: {e}"))?;
    let path = dir.join("trusted_peers.json");
    let Some(mut peers) = read_trust_store(&path)? else {
        return Ok(false);
    };
    let normalized = peer_id.to_hex();
    let before = peers.len();
    peers.retain(|entry| entry != &normalized && PeerId::from_hex(entry).ok() != Some(peer_id));
    if peers.len() == before {
        return Ok(false);
    }
    let json =
        serde_json::to_string_pretty(&peers).map_err(|e| format!("encode trust store: {e}"))?;
    write_private_atomic(
        dir,
        &path,
        "write trust store",
        "trusted_peers.json",
        &format!("{json}\n"),
    )?;
    Ok(true)
}

fn decode_seed_hex(hex: &str) -> Result<[u8; 32], String> {
    let s = hex.trim();
    if s.len() != 64 {
        return Err("invalid identity.key length".to_string());
    }
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid identity.key hex: non-hex character".to_string());
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("invalid identity.key hex: {e}"))?;
    }
    Ok(out)
}

#[cfg(unix)]
fn verify_private_perms(meta: &fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "read identity: insecure permissions {mode:#05o} on identity.key"
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_private_perms(_meta: &fs::Metadata) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file_identity(_a: &fs::Metadata, _b: &fs::Metadata) -> bool {
    true
}

fn write_private_atomic(
    dir: &Path,
    target_path: &Path,
    op: &str,
    name: &str,
    content: &str,
) -> Result<(), String> {
    match fs::symlink_metadata(target_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("{op}: {name} must not be a symlink"));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{op}: {e}"));
        }
        _ => {}
    }
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path).map_err(|e| format!("{op}: {e}"))?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|_| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("{op}: {e}"));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("{op}: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::decode_seed_hex;

    #[test]
    fn decode_seed_hex_rejects_multibyte_utf8_without_panicking() {
        let multibyte = format!("a{}b", "\u{00e9}".repeat(31));
        assert_eq!(multibyte.len(), 64);
        assert!(decode_seed_hex(&multibyte).is_err());
    }

    #[test]
    fn decode_seed_hex_rejects_leading_plus_sign() {
        let plus_prefixed = "+0".repeat(32);
        assert_eq!(plus_prefixed.len(), 64);
        assert!(decode_seed_hex(&plus_prefixed).is_err());
    }

    fn unique_test_dir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ghostmesh_cfg_{tag}_{}_{n}", std::process::id()));
        let _ = super::fs::remove_dir_all(&dir);
        super::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn load_and_init_reject_permissive_identity_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("repro_perm");
        let key_path = dir.join("identity.key");
        super::fs::write(&key_path, format!("{}\n", "11".repeat(32))).unwrap();
        super::fs::set_permissions(&key_path, super::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(super::load_identity(&dir).is_err());
        assert!(super::init_identity(&dir, false).is_err());

        let _ = super::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn init_identity_creates_0o600_key_without_leftover_tmp() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("create_600");
        let (peer_id, created) = super::init_identity(&dir, false).unwrap();
        assert!(created);

        let key_path = dir.join("identity.key");
        let mode = super::fs::symlink_metadata(&key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(super::fs::read_dir(&dir).unwrap().count(), 1);
        assert_eq!(
            super::load_identity(&dir).unwrap().unwrap().peer_id(),
            peer_id
        );

        for bad_mode in [0o640, 0o604, 0o660, 0o606] {
            super::fs::set_permissions(&key_path, super::fs::Permissions::from_mode(bad_mode))
                .unwrap();
            assert!(super::load_identity(&dir).is_err());
        }
        let _ = super::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_and_force_init_reject_symlink_without_overwriting_target() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = unique_test_dir("symlink");
        let target = dir.join("victim.key");
        let seed_body = format!("{}\n", "22".repeat(32));
        super::fs::write(&target, &seed_body).unwrap();
        super::fs::set_permissions(&target, super::fs::Permissions::from_mode(0o600)).unwrap();

        let key_path = dir.join("identity.key");
        symlink(&target, &key_path).unwrap();

        assert!(super::load_identity(&dir).is_err());
        assert!(super::init_identity(&dir, false).is_err());
        assert!(super::init_identity(&dir, true).is_err());
        assert_eq!(super::fs::read_to_string(&target).unwrap(), seed_body);

        let _ = super::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn trust_store_rejects_missing_dangling_symlink_and_unreadable() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = unique_test_dir("trust_store");
        assert!(super::load_trusted_peers(&dir)
            .unwrap_err()
            .contains("trust store not found"));

        let victim = dir.join("victim.json");
        let store = dir.join("trusted_peers.json");
        symlink(&victim, &store).unwrap();
        assert!(super::load_trusted_peers(&dir)
            .unwrap_err()
            .contains("symlink"));
        assert!(super::trust_peer(&dir, &"a".repeat(64))
            .unwrap_err()
            .contains("symlink"));
        assert!(!victim.exists());

        super::fs::remove_file(&store).unwrap();
        super::fs::write(&store, "[]\n").unwrap();
        assert!(super::load_trusted_peers(&dir).unwrap().is_empty());

        super::fs::set_permissions(&store, super::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(super::load_trusted_peers(&dir).is_err());
        assert!(super::trust_peer(&dir, &"b".repeat(64)).is_err());

        let _ = super::fs::set_permissions(&store, super::fs::Permissions::from_mode(0o600));
        let _ = super::fs::remove_dir_all(&dir);
    }

    #[test]
    fn untrust_peer_revokes_normalized_peer_and_handles_missing_and_absent() {
        let dir = unique_test_dir("untrust_ok");
        let (p1, p2) = ("aa".repeat(32), "bb".repeat(32));
        let missing = dir.join("missing");
        assert!(!super::untrust_peer(&missing, &p1).unwrap());
        assert!(!missing.exists());
        assert!(super::untrust_peer(&dir, "bad").is_err());

        super::trust_peer(&dir, &p1).unwrap();
        super::trust_peer(&dir, &p2).unwrap();
        assert!(super::untrust_peer(&dir, &p1.to_uppercase()).unwrap());
        assert!(!super::untrust_peer(&dir, &p1).unwrap());
        assert_eq!(super::fs::read_dir(&dir).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = super::fs::symlink_metadata(dir.join("trusted_peers.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let remaining = super::load_trusted_peers(&dir).unwrap();
        assert_eq!(remaining.len(), 1);
        assert!(remaining.contains(&super::PeerId::from_hex(&p2).unwrap()));
        let _ = super::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn untrust_peer_rejects_symlink_unreadable_dir_and_corrupt_store() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = unique_test_dir("untrust_safe");
        let peer = "aa".repeat(32);
        let victim = dir.join("victim.json");
        let store = dir.join("trusted_peers.json");
        let body = format!("[\"{peer}\"]\n");
        super::fs::write(&victim, &body).unwrap();
        symlink(&victim, &store).unwrap();
        assert!(super::untrust_peer(&dir, &peer)
            .unwrap_err()
            .contains("symlink"));
        assert_eq!(super::fs::read_to_string(&victim).unwrap(), body);

        super::fs::remove_file(&store).unwrap();
        super::fs::create_dir(&store).unwrap();
        assert!(super::untrust_peer(&dir, &peer)
            .unwrap_err()
            .contains("regular file"));

        super::fs::remove_dir(&store).unwrap();
        super::fs::write(&store, "{bad").unwrap();
        assert!(super::untrust_peer(&dir, &peer)
            .unwrap_err()
            .contains("parse trust store"));

        super::fs::write(&store, &body).unwrap();
        super::fs::set_permissions(&store, super::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(super::untrust_peer(&dir, &peer).is_err());

        let _ = super::fs::set_permissions(&store, super::fs::Permissions::from_mode(0o600));
        let _ = super::fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_identity_is_idempotent_unless_forced() {
        let dir = unique_test_dir("init_idem");
        let (first, created) = super::init_identity(&dir, false).unwrap();
        assert!(created);

        let (second, created_again) = super::init_identity(&dir, false).unwrap();
        assert!(!created_again);
        assert_eq!(first, second);

        let (forced, created_forced) = super::init_identity(&dir, true).unwrap();
        assert!(created_forced);
        assert_ne!(first, forced);

        let _ = super::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trust_peer_is_idempotent_and_rejects_invalid_hex() {
        let dir = unique_test_dir("trust_idem");
        let peer = "bb".repeat(32);
        assert!(super::trust_peer(&dir, &peer).unwrap());
        assert!(!super::trust_peer(&dir, &peer).unwrap());

        assert!(super::trust_peer(&dir, "not-hex")
            .unwrap_err()
            .contains("invalid peer_id"));

        let _ = super::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_trusted_peers_rejects_missing_and_invalid_entries() {
        let dir = unique_test_dir("load_trust_err");
        assert!(super::load_trusted_peers(&dir)
            .unwrap_err()
            .contains("trust store not found"));

        super::fs::create_dir_all(&dir).unwrap();
        super::fs::write(dir.join("trusted_peers.json"), "[\"bad-peer\"]\n").unwrap();
        assert!(super::load_trusted_peers(&dir)
            .unwrap_err()
            .contains("invalid peer_id in trust store"));

        let _ = super::fs::remove_dir_all(&dir);
    }
}
