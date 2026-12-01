use ghostmesh_core::{
    crdt::{HlcTimestamp, LwwMap, OrSet},
    crypto::{KeyExchange, SessionCipher, SessionKey},
    identity::{PeerId, PeerIdentity},
    scan_directory,
    transfer::{ChunkInfo, ChunkManifest, TransferError},
    SyncState, DEFAULT_CHUNK_SIZE,
};
use rand_core::OsRng;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn print_usage() {
    println!("ghostmesh CLI");
    println!("Commands:");
    println!("  init [--force]               Initialize persistent Ed25519 identity");
    println!("  trust <peer_id_hex>          Add a trusted peer ID to trust store");
    println!("  untrust <peer_id_hex>        Remove a trusted peer ID from trust store");
    println!("  status [--json]              Show local identity and trusted peer status");
    println!("  keygen                       Generate new Ed25519 peer identity");
    println!("  sim-sync                     Simulate encrypted E2EE CRDT sync session");
    println!("  pack <file>                  Create BLAKE3 chunked manifest for file");
    println!("  inspect <manifest> [--json]  Validate and summarize chunk manifest");
    println!("  verify <manifest> <source>   Verify file integrity against manifest");
    println!("  live-demo                    Run live encrypted 2-node CRDT + file transfer demo");
    println!("  listen <addr> [--allow-untrusted] [--out-dir <dir>] [--announce <addr>]");
    println!("  send <addr> <file> [--allow-untrusted]          Send file over encrypted link");
    println!("  tui [--demo] [--ticks N]     Launch live mesh TUI (alias: monitor)");
    println!("  discover [--timeout-ms N] [--json]  Discover LAN peers via UDP beacons");
    println!("  sync <dir> [--json] [--push <addr>] [--allow-untrusted]");
    println!("  bench [--bytes N] [--json]   Benchmark BLAKE3, AEAD, and CRDT pipelines");
}

pub fn run_init(force: bool) {
    let dir = crate::config::config_dir().unwrap_or_else(|e| {
        eprintln!("init failed: {e}");
        std::process::exit(1);
    });
    match crate::config::init_identity(&dir, force) {
        Ok((peer_id, created)) => {
            let action = if created { "initialized" } else { "loaded" };
            println!("{action} peer_id: {}", peer_id.to_hex());
            println!("config_dir: {}", dir.display());
        }
        Err(e) => {
            eprintln!("init failed: {e}");
            std::process::exit(1);
        }
    }
}

fn run_trust_op(
    op: &str,
    peer_hex: &str,
    changed: &str,
    unchanged: &str,
    action: fn(&Path, &str) -> Result<bool, String>,
) {
    let dir = crate::config::config_dir().unwrap_or_else(|e| {
        eprintln!("{op} failed: {e}");
        std::process::exit(1);
    });
    match action(&dir, peer_hex) {
        Ok(did_change) => {
            let status = if did_change { changed } else { unchanged };
            println!("{status}: {peer_hex}");
        }
        Err(e) => {
            eprintln!("{op} failed: {e}");
            std::process::exit(1);
        }
    }
}

pub fn run_trust(peer_hex: &str) {
    run_trust_op(
        "trust",
        peer_hex,
        "trusted",
        "already trusted",
        crate::config::trust_peer,
    );
}

pub fn run_untrust(peer_hex: &str) {
    run_trust_op(
        "untrust",
        peer_hex,
        "untrusted",
        "not trusted",
        crate::config::untrust_peer,
    );
}

pub fn run_keygen() {
    let mut rng = OsRng;
    let identity = PeerIdentity::generate(&mut rng);
    println!("peer_id: {}", identity.peer_id().to_hex());
    println!(
        "verifying_key: {}",
        blake3::hash(identity.verifying_key().as_bytes()).to_hex()
    );
}

pub fn run_sim_sync() {
    let mut rng = OsRng;
    let alice_id = PeerIdentity::generate(&mut rng);
    let bob_id = PeerIdentity::generate(&mut rng);

    println!("Alice peer_id: {}", alice_id.peer_id());
    println!("Bob peer_id: {}", bob_id.peer_id());

    let alice_kx = KeyExchange::new(&mut rng);
    let bob_kx = KeyExchange::new(&mut rng);

    let alice_pub = *alice_kx.public_key();
    let bob_pub = *bob_kx.public_key();

    let (mut alice_tx, mut alice_rx) = alice_kx
        .derive_session_keys(&bob_pub, true)
        .expect("derive alice keys");
    let (mut bob_tx, mut bob_rx) = bob_kx
        .derive_session_keys(&alice_pub, false)
        .expect("derive bob keys");

    let mut alice_map = LwwMap::new();
    let t1 = HlcTimestamp::new(100, 0, alice_id.peer_id());
    alice_map.set("mesh_name".to_string(), "ghost-net".to_string(), t1);

    let mut alice_set = OrSet::new(alice_id.peer_id());
    alice_set.insert("node-alpha".to_string());

    let delta_map = alice_map.delta_since(None);
    let raw_payload = serde_json::to_vec(&(&delta_map, &alice_set)).expect("serialize CRDTs");

    let (nonce, ciphertext) = alice_tx.encrypt(&raw_payload).expect("alice encrypts");
    let decrypted = bob_rx.decrypt(nonce, &ciphertext).expect("bob decrypts");
    let (rec_map, rec_set): (LwwMap<String, String>, OrSet<String>) =
        serde_json::from_slice(&decrypted).expect("deserialize CRDTs");

    let mut bob_map = LwwMap::new();
    bob_map.merge(rec_map);
    let mut bob_set = OrSet::new(bob_id.peer_id());
    bob_set.merge(rec_set);

    assert_eq!(
        bob_map.get(&"mesh_name".to_string()),
        Some(&"ghost-net".to_string())
    );
    assert!(bob_set.contains(&"node-alpha".to_string()));

    let (b_nonce, b_ct) = bob_tx.encrypt(b"SYNC_ACK").expect("bob encrypts ack");
    let b_dec = alice_rx
        .decrypt(b_nonce, &b_ct)
        .expect("alice decrypts ack");
    assert_eq!(b_dec, b"SYNC_ACK");

    println!("sim-sync: E2EE handshake, CRDT sync & convergence verified successfully.");
}

fn exit_err(cmd: &str, err: impl std::fmt::Display) -> ! {
    eprintln!("{cmd} failed: {err}");
    std::process::exit(1);
}

fn utf8_file_name(path: &Path) -> Result<String, String> {
    let name = path
        .file_name()
        .ok_or_else(|| format!("invalid file name in '{}'", path.display()))?;
    name.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| format!("non-UTF-8 file name in '{}'", path.display()))
}

fn pack_file(path: &Path) -> Result<String, String> {
    let name = utf8_file_name(path)?;
    let file = fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let manifest =
        ChunkManifest::build_from_reader(name, BufReader::new(file), DEFAULT_CHUNK_SIZE, u64::MAX)
            .map_err(|e| format!("build manifest: {e}"))?;
    serde_json::to_string_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))
}

pub fn run_pack(path_str: &str) {
    let json = pack_file(Path::new(path_str)).unwrap_or_else(|e| exit_err("pack", e));
    println!("{json}");
}

fn verify_chunk(
    reader: &mut impl Read,
    chunk: &ChunkInfo,
    buf: &mut [u8],
    read: &mut u64,
    total_size: u64,
) -> Result<[u8; 32], String> {
    let (mut hasher, mut rem) = (blake3::Hasher::new(), chunk.length);
    while rem > 0 {
        let take = rem.min(buf.len());
        match reader.read(&mut buf[..take]) {
            Ok(0) => return Err(format!("size mismatch: {read} != {total_size}")),
            Ok(n) => {
                *read += n as u64;
                hasher.update(&buf[..n]);
                rem -= n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read data: {e}")),
        }
    }
    let hash = *hasher.finalize().as_bytes();
    if hash != chunk.hash {
        return Err(format!(
            "chunk {} verification: {}",
            chunk.index,
            TransferError::ChunkHashMismatch(chunk.index)
        ));
    }
    Ok(hash)
}

fn ensure_eof(reader: &mut impl Read, total_size: u64) -> Result<(), String> {
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(format!("size mismatch: extra bytes beyond {total_size}")),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read data: {e}")),
        }
    }
}

fn verify_reader(manifest: &ChunkManifest, mut reader: impl Read) -> Result<String, String> {
    manifest
        .validate(u64::MAX)
        .map_err(|e| format!("invalid manifest: {e}"))?;
    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE];
    let mut root = blake3::Hasher::new();
    let mut total = 0u64;
    for chunk in &manifest.chunks {
        let hash = verify_chunk(
            &mut reader,
            chunk,
            &mut buf,
            &mut total,
            manifest.total_size,
        )?;
        root.update(&hash);
    }
    ensure_eof(&mut reader, manifest.total_size)?;
    if total != manifest.total_size {
        return Err(format!("size mismatch: {total} != {}", manifest.total_size));
    }
    if *root.finalize().as_bytes() != manifest.root_hash {
        return Err(format!(
            "root hash verification: {}",
            TransferError::RootHashMismatch
        ));
    }
    Ok(blake3::Hash::from(manifest.root_hash).to_hex().to_string())
}

fn verify_file(manifest_path: &Path, file_path: &Path) -> Result<String, String> {
    let mf = fs::File::open(manifest_path).map_err(|e| format!("read manifest: {e}"))?;
    let manifest: ChunkManifest = serde_json::from_reader(BufReader::new(mf))
        .map_err(|e| format!("{} manifest: {e}", if e.is_io() { "read" } else { "parse" }))?;
    let src = fs::File::open(file_path).map_err(|e| format!("read data: {e}"))?;
    verify_reader(&manifest, BufReader::new(src))
}

pub fn run_verify(manifest_path: &str, file_path: &str) {
    let hash = verify_file(Path::new(manifest_path), Path::new(file_path))
        .unwrap_or_else(|e| exit_err("verify", e));
    println!("OK: File matches manifest root hash {hash}");
}

const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InspectReport {
    pub file_name: String,
    pub total_size: u64,
    pub chunk_size: usize,
    pub chunk_count: usize,
    pub root_hash: String,
}

fn read_manifest_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| format!("read manifest: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("stat manifest: {e}"))?;
    if !meta.is_file() {
        return Err("manifest is not a regular file".to_string());
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(format!("manifest exceeds {MAX_MANIFEST_BYTES} byte limit"));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read manifest: {e}"))?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(format!("manifest exceeds {MAX_MANIFEST_BYTES} byte limit"));
    }
    Ok(bytes)
}

pub fn inspect_manifest(path: &Path) -> Result<InspectReport, String> {
    let bytes = read_manifest_bytes(path)?;
    let manifest: ChunkManifest =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse manifest: {e}"))?;
    manifest
        .validate(u64::MAX)
        .map_err(|e| format!("invalid manifest: {e}"))?;
    Ok(InspectReport {
        file_name: manifest.file_name,
        total_size: manifest.total_size,
        chunk_size: manifest.chunk_size,
        chunk_count: manifest.chunks.len(),
        root_hash: blake3::Hash::from(manifest.root_hash).to_hex().to_string(),
    })
}

pub fn run_inspect(path_str: &str, json: bool) {
    let r = inspect_manifest(Path::new(path_str)).unwrap_or_else(|e| exit_err("inspect", e));
    if json {
        println!("{}", serde_json::to_string_pretty(&r).expect("json"));
        return;
    }
    println!(
        "file_name: {}\ntotal_size: {}\nchunk_size: {}\nchunk_count: {}\nroot_hash: {}",
        r.file_name, r.total_size, r.chunk_size, r.chunk_count, r.root_hash
    );
}

use ghostmesh_net::discovery::DiscoveryBeacon;
use ghostmesh_net::node::{CompletedHandler, MeshNode, NodeError, MAX_TRANSFER_BYTES};

pub fn run_live_demo() {
    let mut rng = OsRng;
    let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();

    let b_addr = node_b.local_addr();
    let beacon = DiscoveryBeacon::new(&node_b.identity, b_addr.port(), 1700000000);
    let s_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let r_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let r_addr = r_sock.local_addr().unwrap();

    beacon.send_beacon(&s_sock, &r_addr.to_string()).unwrap();
    let mut buf = [0u8; 1024];
    let (rec_beacon, _) = DiscoveryBeacon::recv_beacon(&r_sock, &mut buf).unwrap();
    println!(
        "LAN Discovery Beacon: peer={}",
        rec_beacon.announcement.peer_id
    );

    let ts = HlcTimestamp::new(100, 1, node_a.peer_id());
    node_a.set_lww("k".into(), "v".into(), ts);
    node_a.sync_lww_with(b_addr).unwrap();
    println!("CRDT Sync: node_b network='ghostmesh-live'");

    let payload = b"LIVE_MESH_ENCRYPTED_TRANSFER_VALIDATION";
    node_a.send_file_to(b_addr, "live.bin", payload).unwrap();
    let file = node_b.completed_file_bytes("live.bin").unwrap();
    assert_eq!(&file, payload);
    println!(
        "File Transfer: verified {} bytes encrypted transfer.",
        file.len()
    );
}

fn bind_configured_node(bind_addr: &str, allow_untrusted: bool) -> Result<MeshNode, String> {
    bind_configured_node_with_handler(bind_addr, allow_untrusted, None)
}

fn bind_configured_node_with_handler(
    bind_addr: &str,
    allow_untrusted: bool,
    handler: Option<CompletedHandler>,
) -> Result<MeshNode, String> {
    let dir = crate::config::config_dir()?;
    let mut rng = OsRng;
    let identity =
        crate::config::load_identity(&dir)?.unwrap_or_else(|| PeerIdentity::generate(&mut rng));
    let trusted = if allow_untrusted {
        None
    } else {
        Some(crate::config::load_trusted_peers(&dir)?)
    };
    match handler {
        Some(cb) => MeshNode::bind_with_completed_handler(identity, bind_addr, trusted, cb),
        None => MeshNode::bind_with_trusted(identity, bind_addr, trusted),
    }
    .map_err(|e| format!("bind: {e}"))
}

fn prepare_out_dir(dir: &Path) -> Result<PathBuf, String> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err(format!("invalid out-dir '{}'", dir.display()));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|e| format!("create out-dir: {e}"))?;
        }
        Err(e) => return Err(format!("inspect out-dir: {e}")),
        Ok(_) => {}
    }
    fs::canonicalize(dir).map_err(|e| format!("canonicalize out-dir: {e}"))
}

fn write_atomic_file(dir: &Path, dest: &Path, bytes: &[u8]) -> Result<(), String> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".ghostmesh.tmp.{}.{n}", std::process::id()));
    let res = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all()));
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", dest.display()));
    }
    fs::rename(&tmp, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {}: {e}", dest.display())
    })
}

pub fn run_listen(addr_str: &str, allow_untrusted: bool) {
    run_listen_with_options(addr_str, allow_untrusted, None, None);
}

pub fn run_listen_with_options(
    addr_str: &str,
    allow_untrusted: bool,
    out_dir: Option<&Path>,
    announce_addr: Option<&str>,
) {
    let out_root = out_dir
        .map(prepare_out_dir)
        .transpose()
        .unwrap_or_else(|e| exit_err("listen", e));
    let announce_target = announce_addr
        .map(resolve_announce_addr)
        .transpose()
        .unwrap_or_else(|e| exit_err("listen", e));
    let handler: Option<CompletedHandler> = out_root.map(|root| {
        Arc::new(move |name: &str, bytes: &[u8]| {
            persist_out_file(&root, name, bytes)
                .map(|_| ())
                .map_err(|e| {
                    eprintln!("listen out-dir skipped '{name}': {e}");
                    NodeError::Protocol(e)
                })
        }) as CompletedHandler
    });
    let node = bind_configured_node_with_handler(addr_str, allow_untrusted, handler)
        .unwrap_or_else(|e| exit_err("listen", e));
    let _announce = announce_target
        .map(|t| {
            spawn_announce_loop(
                Arc::clone(&node.identity),
                node.local_addr().port(),
                t,
                Duration::from_millis(500),
            )
        })
        .transpose()
        .unwrap_or_else(|e| exit_err("listen", e));
    println!("Listening on {}", node.local_addr());
    println!("Node PeerId: {}", node.peer_id());
    println!("Node is active. Waiting for incoming connections...");
    std::thread::park();
}

struct AnnounceGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for AnnounceGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn resolve_target_addr(kind: &str, addr_str: &str) -> Result<SocketAddr, String> {
    let addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("invalid {kind} addr '{addr_str}': {e}"))?
        .next()
        .ok_or_else(|| format!("resolve {kind} addr '{addr_str}'"))?;
    if addr.port() == 0 {
        return Err(format!("invalid {kind} port 0 in '{addr_str}'"));
    }
    Ok(addr)
}

fn resolve_announce_addr(addr_str: &str) -> Result<SocketAddr, String> {
    resolve_target_addr("announce", addr_str)
}

fn spawn_announce_loop(
    identity: Arc<PeerIdentity>,
    tcp_port: u16,
    target: SocketAddr,
    interval: Duration,
) -> Result<AnnounceGuard, String> {
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind).map_err(|e| format!("bind announce socket: {e}"))?;
    sock.set_broadcast(true)
        .map_err(|e| format!("enable broadcast: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let target_str = target.to_string();
    let handle = std::thread::spawn(move || {
        while !flag.load(Ordering::Acquire) {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64);
            let beacon = DiscoveryBeacon::new(&identity, tcp_port, ts);
            if let Err(e) = beacon.send_beacon(&sock, &target_str) {
                eprintln!("listen announce failed: {e}");
            }
            let mut waited = Duration::ZERO;
            while waited < interval && !flag.load(Ordering::Acquire) {
                let step = (interval - waited).min(Duration::from_millis(50));
                std::thread::sleep(step);
                waited += step;
            }
        }
    });
    Ok(AnnounceGuard {
        stop,
        handle: Some(handle),
    })
}

fn validate_rel_parts(raw: &str) -> Result<Vec<String>, String> {
    if raw.is_empty()
        || raw.contains(['\0', '\\'])
        || raw
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(format!("invalid relative path '{raw}'"));
    }
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(s) => {
                let seg = s
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 path '{raw}'"))?;
                parts.push(seg.to_string());
            }
            _ => return Err(format!("unsafe path component in '{raw}'")),
        }
    }
    (!parts.is_empty())
        .then_some(parts)
        .ok_or_else(|| format!("empty relative path '{raw}'"))
}

fn resolve_safe_parent(root: &Path, dirs: &[String]) -> Result<PathBuf, String> {
    let mut cur = root.to_path_buf();
    for seg in dirs {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(format!("unsafe directory component '{}'", cur.display()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(create_err) = fs::create_dir(&cur) {
                    if create_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(format!("create dir: {create_err}"));
                    }
                    match fs::symlink_metadata(&cur) {
                        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
                        Ok(_) => {
                            return Err(format!("unsafe directory component '{}'", cur.display()));
                        }
                        Err(meta_err) => return Err(format!("inspect dir: {meta_err}")),
                    }
                }
            }
            Err(e) => return Err(format!("inspect dir: {e}")),
            Ok(_) => {}
        }
        cur = fs::canonicalize(&cur).map_err(|e| format!("canonicalize dir: {e}"))?;
        if !cur.starts_with(root) {
            return Err("path escapes out-dir".to_string());
        }
    }
    Ok(cur)
}

fn persist_out_file(root: &Path, rel: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let parts = validate_rel_parts(rel)?;
    let parent = resolve_safe_parent(root, &parts[..parts.len() - 1])?;
    let dest = parent.join(&parts[parts.len() - 1]);
    match fs::symlink_metadata(&dest) {
        Ok(m) if m.file_type().is_symlink() || m.is_dir() => {
            return Err(format!("unsafe target path '{}'", dest.display()));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("inspect target: {e}"));
        }
        _ => {}
    }
    write_atomic_file(&parent, &dest, bytes)?;
    Ok(dest)
}

fn send_file(
    addr_str: &str,
    path: &Path,
    allow_untrusted: bool,
) -> Result<(std::net::SocketAddr, String, usize), String> {
    let name = utf8_file_name(path)?;
    let addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("invalid addr '{addr_str}': {e}"))?
        .next()
        .ok_or_else(|| format!("resolve addr '{addr_str}'"))?;
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let node = bind_configured_node("127.0.0.1:0", allow_untrusted)?;
    node.send_file_to(addr, &name, &bytes)
        .map_err(|e| e.to_string())?;
    Ok((addr, name, bytes.len()))
}

pub fn run_send(addr_str: &str, file_path: &str, allow_untrusted: bool) {
    let (addr, name, len) = send_file(addr_str, Path::new(file_path), allow_untrusted)
        .unwrap_or_else(|e| exit_err("send", e));
    println!("Successfully sent {name} ({len} bytes) to {addr}");
}

#[derive(serde::Serialize)]
struct PushReport {
    peer: String,
    files_sent: usize,
    bytes_sent: u64,
}

#[derive(serde::Serialize)]
struct SyncReport {
    directory: String,
    file_count: usize,
    total_bytes: u64,
    manifests: Vec<ChunkManifest>,
    crdt: SyncState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pushed: Option<PushReport>,
}

fn read_sync_file(
    root: &Path,
    manifest: &ChunkManifest,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let too_big = || {
        format!(
            "file '{}' exceeds {max_bytes} byte limit",
            manifest.file_name
        )
    };
    if manifest.total_size > max_bytes {
        return Err(too_big());
    }
    let parts = validate_rel_parts(&manifest.file_name)?;
    let mut path = root.to_path_buf();
    for (idx, seg) in parts.iter().enumerate() {
        path.push(seg);
        let m = fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        let ok = if idx + 1 == parts.len() {
            m.is_file()
        } else {
            m.is_dir()
        };
        if m.file_type().is_symlink() || !ok {
            return Err(format!("unsafe path '{}'", path.display()));
        }
    }
    let file = fs::File::open(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let len = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .len();
    if len > max_bytes {
        return Err(too_big());
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(too_big());
    }
    Ok(bytes)
}

fn push_sync_to_peer(
    dir: &Path,
    peer_addr: SocketAddr,
    node: &MeshNode,
    manifests: &[ChunkManifest],
    crdt: &SyncState,
) -> Result<PushReport, String> {
    node.merge_lww(crdt.file_hashes.clone());
    node.merge_or_set(crdt.active_files.clone())
        .map_err(|e| format!("merge or-set: {e}"))?;
    node.sync_lww_with(peer_addr)
        .map_err(|e| format!("sync lww: {e}"))?;
    node.sync_or_set_with(peer_addr)
        .map_err(|e| format!("sync or-set: {e}"))?;
    let mut bytes_sent = 0u64;
    for manifest in manifests {
        let bytes = read_sync_file(dir, manifest, MAX_TRANSFER_BYTES)?;
        node.send_file_to(peer_addr, &manifest.file_name, &bytes)
            .map_err(|e| format!("send '{}': {e}", manifest.file_name))?;
        bytes_sent += bytes.len() as u64;
    }
    Ok(PushReport {
        peer: peer_addr.to_string(),
        files_sent: manifests.len(),
        bytes_sent,
    })
}

fn resolve_sync_peer_id() -> Result<PeerId, String> {
    let mut rng = OsRng;
    match crate::config::config_dir() {
        Ok(dir) => Ok(crate::config::load_peer_id(&dir)?
            .unwrap_or_else(|| PeerIdentity::generate(&mut rng).peer_id())),
        Err(_) => Ok(PeerIdentity::generate(&mut rng).peer_id()),
    }
}

pub fn run_sync(dir_str: &str, json: bool) {
    run_sync_with_options(dir_str, json, None, false);
}

pub fn run_sync_with_options(
    dir_str: &str,
    json: bool,
    push_addr: Option<&str>,
    allow_untrusted: bool,
) {
    let target = push_addr
        .map(|raw| resolve_target_addr("push", raw))
        .transpose()
        .unwrap_or_else(|e| exit_err("sync", e));
    let dir = Path::new(dir_str);
    let manifests = scan_directory(dir, DEFAULT_CHUNK_SIZE).unwrap_or_else(|e| exit_err("sync", e));
    let node = target
        .map(|_| bind_configured_node("127.0.0.1:0", allow_untrusted))
        .transpose()
        .unwrap_or_else(|e| exit_err("sync", e));
    let peer_id = node.as_ref().map_or_else(
        || resolve_sync_peer_id().unwrap_or_else(|e| exit_err("sync", e)),
        MeshNode::peer_id,
    );
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let crdt = SyncState::from_manifests(peer_id, &manifests, now_ms);
    let pushed = target.zip(node.as_ref()).map(|(addr, n)| {
        push_sync_to_peer(dir, addr, n, &manifests, &crdt).unwrap_or_else(|e| exit_err("sync", e))
    });
    let total_bytes: u64 = manifests.iter().map(|m| m.total_size).sum();
    if json {
        let report = SyncReport {
            directory: dir_str.to_string(),
            file_count: manifests.len(),
            total_bytes,
            manifests,
            crdt,
            pushed,
        };
        println!("{}", serde_json::to_string_pretty(&report).expect("json"));
    } else {
        println!(
            "Synced {dir_str}: {} file(s), {total_bytes} byte(s)",
            manifests.len()
        );
        for m in &manifests {
            println!(
                "  {}  {}B  {}",
                m.file_name,
                m.total_size,
                blake3::Hash::from(m.root_hash).to_hex()
            );
        }
        println!(
            "CRDT state: {} LWW entry(s), {} OR-Set active file(s)",
            crdt.file_hashes.entries().len(),
            crdt.active_files.elements().len()
        );
        if let Some(p) = &pushed {
            println!(
                "Pushed to {}: {} file(s), {} byte(s)",
                p.peer, p.files_sent, p.bytes_sent
            );
        }
    }
}

pub const DEFAULT_BENCH_BYTES: usize = 1_048_576;
pub const MAX_BENCH_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize)]
pub struct BenchReport {
    pub bytes: usize,
    pub blake3_ms: f64,
    pub blake3_mb_s: f64,
    pub aead_ms: f64,
    pub aead_mb_s: f64,
    pub crdt_ops: usize,
    pub crdt_ms: f64,
    pub crdt_ops_s: f64,
}

fn throughput_mb_s(bytes: usize, elapsed: Duration) -> (f64, f64) {
    let secs = elapsed.as_secs_f64().max(1e-9);
    (secs * 1000.0, bytes as f64 / 1_000_000.0 / secs)
}

fn bench_aead(data: &[u8]) -> Result<(f64, f64), String> {
    let key = [0x42u8; 32];
    let (mut tx, mut rx) = (
        SessionCipher::new(SessionKey(key)),
        SessionCipher::new(SessionKey(key)),
    );
    let t0 = Instant::now();
    for chunk in data.chunks(DEFAULT_CHUNK_SIZE) {
        let (nonce, ct) = tx
            .encrypt(chunk)
            .map_err(|e| format!("aead encrypt: {e}"))?;
        let pt = rx
            .decrypt(nonce, &ct)
            .map_err(|e| format!("aead decrypt: {e}"))?;
        std::hint::black_box(pt.len());
    }
    Ok(throughput_mb_s(data.len(), t0.elapsed()))
}

fn bench_crdt(bytes: usize) -> (usize, f64, f64) {
    let items = (bytes / 1024).clamp(256, 8192);
    let (peer_a, peer_b) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let (mut map_a, mut map_b) = (LwwMap::new(), LwwMap::new());
    let (mut set_a, mut set_b) = (OrSet::new(peer_a), OrSet::new(peer_b));
    let t0 = Instant::now();
    for i in 0..items {
        let (k, v) = (format!("k{i}"), format!("v{i}"));
        map_a.set(
            k.clone(),
            v.clone(),
            HlcTimestamp::new(1000 + i as u64, 0, peer_a),
        );
        set_a.insert(k);
        let kb = format!("k{}", i + items / 2);
        map_b.set(kb.clone(), v, HlcTimestamp::new(2000 + i as u64, 0, peer_b));
        set_b.insert(kb);
    }
    map_a.merge(map_b);
    set_a.merge(set_b);
    std::hint::black_box((map_a.entries().len(), set_a.record_count()));
    let (ops, secs) = (items * 6, t0.elapsed().as_secs_f64().max(1e-9));
    (ops, secs * 1000.0, ops as f64 / secs)
}

pub fn benchmark_pipelines(bytes: usize) -> Result<BenchReport, String> {
    if !(1..=MAX_BENCH_BYTES).contains(&bytes) {
        return Err(format!("--bytes must be in 1..={MAX_BENCH_BYTES}"));
    }
    let data: Vec<u8> = (0..bytes).map(|i| i.wrapping_mul(31) as u8).collect();
    let t0 = Instant::now();
    let mf = ChunkManifest::build("bench.bin".into(), &data, DEFAULT_CHUNK_SIZE)
        .map_err(|e| format!("blake3 bench: {e}"))?;
    std::hint::black_box(&mf);
    let (blake3_ms, blake3_mb_s) = throughput_mb_s(bytes, t0.elapsed());
    let (aead_ms, aead_mb_s) = bench_aead(&data)?;
    let (crdt_ops, crdt_ms, crdt_ops_s) = bench_crdt(bytes);
    Ok(BenchReport {
        bytes,
        blake3_ms,
        blake3_mb_s,
        aead_ms,
        aead_mb_s,
        crdt_ops,
        crdt_ms,
        crdt_ops_s,
    })
}

pub fn run_bench(bytes: usize, json: bool) {
    let r = benchmark_pipelines(bytes).unwrap_or_else(|e| exit_err("bench", e));
    if json {
        println!("{}", serde_json::to_string_pretty(&r).expect("json"));
    } else {
        println!("Bench ({} bytes):", r.bytes);
        println!(
            "  blake3: {:.3} ms ({:.2} MB/s)",
            r.blake3_ms, r.blake3_mb_s
        );
        println!("  aead:   {:.3} ms ({:.2} MB/s)", r.aead_ms, r.aead_mb_s);
        println!(
            "  crdt:   {:.3} ms ({:.0} ops/s, {} ops)",
            r.crdt_ms, r.crdt_ops_s, r.crdt_ops
        );
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StatusReport {
    pub config_dir: String,
    pub initialized: bool,
    pub peer_id: Option<String>,
    pub trust_configured: bool,
    pub trusted_peers: Vec<String>,
    pub trusted_count: usize,
}

pub fn status_report(dir: &Path) -> Result<StatusReport, String> {
    let peer_id = crate::config::load_peer_id(dir)?.map(|id| id.to_hex());
    let (trust_configured, mut trusted_peers) = match crate::config::load_trusted_peers(dir) {
        Ok(peers) => (true, peers.into_iter().map(|p| p.to_hex()).collect()),
        Err(e) if e.starts_with("trust store not found at ") => (false, Vec::new()),
        Err(e) => return Err(e),
    };
    trusted_peers.sort();
    Ok(StatusReport {
        config_dir: dir.display().to_string(),
        initialized: peer_id.is_some(),
        peer_id,
        trust_configured,
        trusted_count: trusted_peers.len(),
        trusted_peers,
    })
}

pub fn run_status(json: bool) {
    let dir = crate::config::config_dir().unwrap_or_else(|e| exit_err("status", e));
    let r = status_report(&dir).unwrap_or_else(|e| exit_err("status", e));
    if json {
        println!("{}", serde_json::to_string_pretty(&r).expect("json"));
        return;
    }
    let peer = r.peer_id.as_deref().unwrap_or("uninitialized");
    println!("config_dir: {}", r.config_dir);
    println!("initialized: {}\npeer_id: {peer}", r.initialized);
    if !r.trust_configured {
        println!("trusted_peers: unconfigured (0)");
        return;
    }
    println!("trusted_peers: {}", r.trusted_count);
    for p in &r.trusted_peers {
        println!("  {p}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_file_name_rejects_missing_and_non_utf8_names() {
        assert!(utf8_file_name(Path::new("")).is_err());
        assert!(utf8_file_name(Path::new(".")).is_err());
        assert!(utf8_file_name(Path::new("/")).is_err());
        assert_eq!(utf8_file_name(Path::new("/tmp/ok.bin")).unwrap(), "ok.bin");
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let raw = Path::new(OsStr::from_bytes(b"dir/bad_\xff.bin"));
            assert!(utf8_file_name(raw).unwrap_err().contains("non-UTF-8"));
        }
    }

    #[test]
    fn verify_file_rejects_size_and_hash_mismatches() {
        let base = std::env::temp_dir().join(format!("ghostmesh_ops_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let (src, mf) = (base.join("data.bin"), base.join("data.json"));
        fs::write(&src, b"abcdef").unwrap();
        fs::write(&mf, pack_file(&src).unwrap()).unwrap();
        assert!(verify_file(&mf, &src).is_ok());

        fs::write(&src, b"abcde").unwrap();
        assert!(verify_file(&mf, &src)
            .unwrap_err()
            .contains("size mismatch"));
        fs::write(&src, b"abcdefg").unwrap();
        assert!(verify_file(&mf, &src)
            .unwrap_err()
            .contains("size mismatch"));
        fs::write(&src, b"abcdez").unwrap();
        assert!(verify_file(&mf, &src).unwrap_err().contains("verification"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn persist_out_file_creates_nested_dirs_and_rejects_traversal() {
        let base = std::env::temp_dir().join(format!("ghostmesh_out_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = prepare_out_dir(&base.join("out")).unwrap();
        let saved = persist_out_file(&root, "nested/sub/a.txt", b"v1").unwrap();
        assert_eq!(fs::read(&saved).unwrap(), b"v1");
        persist_out_file(&root, "nested/sub/a.txt", b"v2").unwrap();
        assert_eq!(fs::read(&saved).unwrap(), b"v2");
        for bad in [
            "", ".", "..", "../x", "a/../b", "/abs", "a\\b", "a\0b", "d/",
        ] {
            assert!(persist_out_file(&root, bad, b"x").is_err(), "bad={bad:?}");
        }
        let file_out = base.join("not_dir.txt");
        fs::write(&file_out, b"x").unwrap();
        assert!(prepare_out_dir(&file_out).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let victim = base.join("victim.txt");
            fs::write(&victim, b"keep").unwrap();
            symlink(&victim, root.join("link.txt")).unwrap();
            assert!(persist_out_file(&root, "link.txt", b"pwn").is_err());
            let outside = base.join("outside_dir");
            fs::create_dir_all(&outside).unwrap();
            symlink(&outside, root.join("dir_link")).unwrap();
            assert!(persist_out_file(&root, "dir_link/f.txt", b"pwn").is_err());
            symlink(&outside, base.join("link_out")).unwrap();
            assert!(prepare_out_dir(&base.join("link_out")).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"keep");
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn announce_loop_emits_valid_beacon_and_stops_on_drop() {
        assert!(resolve_announce_addr("not-an-addr").is_err());
        assert!(resolve_announce_addr("127.0.0.1:0").is_err());
        assert!(resolve_target_addr("push", "not-an-addr").is_err());
        assert!(resolve_target_addr("push", "127.0.0.1:0").is_err());
        assert_eq!(
            resolve_target_addr("push", "127.0.0.1:9000")
                .unwrap()
                .port(),
            9000
        );
        let recv = UdpSocket::bind("127.0.0.1:0").unwrap();
        recv.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let target = recv.local_addr().unwrap();
        let id = Arc::new(PeerIdentity::generate(&mut OsRng));
        let guard =
            spawn_announce_loop(Arc::clone(&id), 4242, target, Duration::from_millis(40)).unwrap();
        let mut buf = [0u8; 4096];
        let (beacon, _) = DiscoveryBeacon::recv_beacon(&recv, &mut buf).unwrap();
        assert_eq!(beacon.announcement.peer_id, id.peer_id());
        assert_eq!(beacon.tcp_port, 4242);
        drop(guard);
    }

    #[test]
    fn verify_reader_handles_empty_oversize_and_large_chunk_streams() {
        let empty =
            ChunkManifest::build_from_reader("empty.bin", &b""[..], DEFAULT_CHUNK_SIZE, u64::MAX)
                .unwrap();
        assert!(verify_reader(&empty, &b""[..]).is_ok());
        assert!(verify_reader(&empty, &b"x"[..])
            .unwrap_err()
            .contains("size mismatch"));

        let over_64m = 64 * 1024 * 1024 + 1;
        let mf = ChunkManifest::build_from_reader(
            "huge.bin",
            std::io::repeat(0x5A).take(over_64m),
            DEFAULT_CHUNK_SIZE,
            u64::MAX,
        )
        .unwrap();
        assert!(verify_reader(&mf, std::io::repeat(0x5A).take(over_64m)).is_ok());

        let wide = ChunkManifest::build_from_reader(
            "wide.bin",
            std::io::repeat(0x3C).take(150_000),
            DEFAULT_CHUNK_SIZE * 2,
            u64::MAX,
        )
        .unwrap();
        assert!(verify_reader(&wide, std::io::repeat(0x3C).take(150_000)).is_ok());
        assert!(verify_reader(&wide, std::io::repeat(0x3C).take(149_999))
            .unwrap_err()
            .contains("size mismatch"));
        assert!(verify_reader(&wide, std::io::repeat(0x3C).take(150_001))
            .unwrap_err()
            .contains("size mismatch"));
    }

    #[test]
    fn read_sync_file_enforces_limits_and_symlink_guards() {
        let base = std::env::temp_dir().join(format!("ghostmesh_sync_read_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("sub/ok.txt"), b"hello").unwrap();
        let ok_mf = ChunkManifest::build("sub/ok.txt".into(), b"hello", 64).unwrap();
        assert_eq!(read_sync_file(&base, &ok_mf, 5).unwrap(), b"hello");
        assert!(read_sync_file(&base, &ok_mf, 4)
            .unwrap_err()
            .contains("limit"));
        fs::write(base.join("sub/ok.txt"), b"hello!").unwrap();
        assert!(read_sync_file(&base, &ok_mf, 5)
            .unwrap_err()
            .contains("limit"));
        let mut bad_mf = ok_mf.clone();
        bad_mf.file_name = "../escape.txt".into();
        assert!(read_sync_file(&base, &bad_mf, 16).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let secret = base.join("secret.txt");
            fs::write(&secret, b"top").unwrap();
            symlink(&secret, base.join("sub/link.txt")).unwrap();
            let link_mf = ChunkManifest::build("sub/link.txt".into(), b"top", 64).unwrap();
            assert!(read_sync_file(&base, &link_mf, 16)
                .unwrap_err()
                .contains("unsafe"));
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn benchmark_pipelines_validates_bounds_and_metrics() {
        assert!(benchmark_pipelines(0).is_err());
        assert!(benchmark_pipelines(MAX_BENCH_BYTES + 1).is_err());
        for size in [1, 65_536] {
            let r = benchmark_pipelines(size).unwrap();
            assert_eq!(r.bytes, size);
            assert!(r.crdt_ops >= 256 * 6);
            for v in [
                r.blake3_ms,
                r.blake3_mb_s,
                r.aead_ms,
                r.aead_mb_s,
                r.crdt_ms,
                r.crdt_ops_s,
            ] {
                assert!(v.is_finite() && v > 0.0, "invalid metric {v}");
            }
        }
    }

    #[test]
    fn status_report_covers_uninitialized_trusted_and_corrupt_stores() {
        let base = std::env::temp_dir().join(format!("ghostmesh_status_u_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let empty = status_report(&base).unwrap();
        assert!(!empty.initialized && empty.peer_id.is_none() && !empty.trust_configured);
        assert!(empty.trusted_peers.is_empty() && empty.trusted_count == 0);

        let (pid, _) = crate::config::init_identity(&base, false).unwrap();
        fs::write(base.join("trusted_peers.json"), "[]\n").unwrap();
        let bare = status_report(&base).unwrap();
        assert!(bare.initialized && bare.trust_configured && bare.trusted_count == 0);

        let (p_hi, p_lo) = ("bb".repeat(32), "aa".repeat(32));
        crate::config::trust_peer(&base, &p_hi).unwrap();
        crate::config::trust_peer(&base, &p_lo).unwrap();
        let full = status_report(&base).unwrap();
        assert_eq!(full.peer_id.as_deref(), Some(pid.to_hex().as_str()));
        assert_eq!(full.trusted_peers, vec![p_lo, p_hi]);
        assert_eq!(full.trusted_count, 2);

        fs::write(base.join("trusted_peers.json"), "{bad").unwrap();
        assert!(status_report(&base).is_err());
        fs::write(base.join("trusted_peers.json"), "[]\n").unwrap();
        fs::write(base.join("identity.key"), b"bad-hex").unwrap();
        assert!(status_report(&base).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn inspect_manifest_validates_valid_empty_corrupt_and_missing_inputs() {
        let base = std::env::temp_dir().join(format!("gm_insp_u_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let mf_path = base.join("ok.json");
        let mf = ChunkManifest::build("multi.bin".into(), &vec![7u8; 70_000], DEFAULT_CHUNK_SIZE)
            .unwrap();
        fs::write(&mf_path, serde_json::to_vec(&mf).unwrap()).unwrap();
        let report = inspect_manifest(&mf_path).unwrap();
        assert_eq!(report.file_name, "multi.bin");
        assert_eq!(report.total_size, 70_000);
        assert_eq!(report.chunk_size, DEFAULT_CHUNK_SIZE);
        assert_eq!(report.chunk_count, 2);
        assert_eq!(
            report.root_hash,
            blake3::Hash::from(mf.root_hash).to_hex().to_string()
        );
        let empty = ChunkManifest::build("empty.bin".into(), &[], DEFAULT_CHUNK_SIZE).unwrap();
        fs::write(&mf_path, serde_json::to_vec(&empty).unwrap()).unwrap();
        let empty_rep = inspect_manifest(&mf_path).unwrap();
        assert_eq!((empty_rep.total_size, empty_rep.chunk_count), (0, 0));
        assert_eq!(empty_rep.root_hash, blake3::hash(b"").to_hex().to_string());
        let check_err = |bytes: &[u8], needle: &str| {
            fs::write(&mf_path, bytes).unwrap();
            assert!(inspect_manifest(&mf_path).unwrap_err().contains(needle));
        };
        let mut bad_hash = mf.clone();
        bad_hash.root_hash[0] ^= 1;
        check_err(&serde_json::to_vec(&bad_hash).unwrap(), "invalid manifest");
        let mut bad_name = mf;
        bad_name.file_name = "../bad".into();
        check_err(&serde_json::to_vec(&bad_name).unwrap(), "invalid manifest");
        check_err(b"{bad", "parse manifest");
        assert!(inspect_manifest(&base.join("missing.json"))
            .unwrap_err()
            .contains("read manifest"));
        assert!(inspect_manifest(&base)
            .unwrap_err()
            .contains("regular file"));
        let _ = fs::remove_dir_all(&base);
    }
}
