use ghostmesh_core::crdt::{HlcTimestamp, LwwMap, OrSet};
use ghostmesh_core::identity::PeerIdentity;
use ghostmesh_core::transfer::ChunkManifest;
use ghostmesh_net::handshake::{client_handshake, server_handshake};
use ghostmesh_net::node::{
    LwwDigest, MeshNode, NodeError, NodeMessage, MAX_ACTIVE_TRANSFERS, MAX_COMPLETED_FILES,
    MAX_CRDT_SYNC_BYTES,
};
use std::collections::HashSet;
use std::net::{TcpListener, TcpStream};

#[test]
fn test_two_node_crdt_convergence() {
    let mut rng = rand_core::OsRng;
    let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();

    let ts1 = HlcTimestamp::new(100, 1, node_a.peer_id());
    let ts2 = HlcTimestamp::new(200, 1, node_b.peer_id());

    node_a.set_lww("title".into(), "Mesh v1".into(), ts1);
    node_b.set_lww("title".into(), "Mesh v2".into(), ts2);
    node_b.set_lww("status".into(), "active".into(), ts1);

    node_a.sync_lww_with(node_b.local_addr()).unwrap();

    assert_eq!(node_a.get_lww("title").as_deref(), Some("Mesh v2"));
    assert_eq!(node_b.get_lww("title").as_deref(), Some("Mesh v2"));
    assert_eq!(node_a.get_lww("status").as_deref(), Some("active"));
    assert_eq!(node_b.get_lww("status").as_deref(), Some("active"));
}

#[test]
fn test_three_node_multi_hop_crdt_convergence() {
    let mut rng = rand_core::OsRng;
    let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_c = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();

    let ts_a = HlcTimestamp::new(100, 0, node_a.peer_id());
    let ts_c = HlcTimestamp::new(100, 0, node_c.peer_id());

    node_a.set_lww("node_a_key".into(), "from_a".into(), ts_a);
    node_c.set_lww("node_c_key".into(), "from_c".into(), ts_c);

    // Sync A <-> B
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    // Sync B <-> C
    node_b.sync_lww_with(node_c.local_addr()).unwrap();
    // Sync A <-> B again so A receives C's delta through B!
    node_a.sync_lww_with(node_b.local_addr()).unwrap();

    assert_eq!(node_a.get_lww("node_c_key").as_deref(), Some("from_c"));
    assert_eq!(node_b.get_lww("node_a_key").as_deref(), Some("from_a"));
    assert_eq!(node_c.get_lww("node_a_key").as_deref(), Some("from_a"));
}

#[test]
fn test_live_chunked_encrypted_file_transfer() {
    let mut rng = rand_core::OsRng;
    let sender_node = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let receiver_node = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();

    let test_file_name = "test_data.bin";
    // 150 KiB file spans multiple 64 KiB chunks
    let original_bytes = vec![0x42u8; 150 * 1024];

    sender_node
        .send_file_to(receiver_node.local_addr(), test_file_name, &original_bytes)
        .unwrap();

    let received_bytes = receiver_node
        .completed_file_bytes(test_file_name)
        .expect("file not found in receiver");
    assert_eq!(received_bytes, original_bytes);
}

#[test]
fn test_two_node_orset_sync_and_add_wins() {
    let mut rng = rand_core::OsRng;
    let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();

    node_a.insert_or_set("alpha".into()).unwrap();
    node_a.insert_or_set("shared".into()).unwrap();
    node_b.insert_or_set("beta".into()).unwrap();

    node_a.sync_or_set_with(node_b.local_addr()).unwrap();

    let elems_a = node_a.or_set_snapshot().elements();
    let elems_b = node_b.or_set_snapshot().elements();
    assert_eq!(elems_a, elems_b);
    assert!(elems_a.contains("alpha") && elems_a.contains("beta") && elems_a.contains("shared"));

    node_b.remove_or_set("alpha");
    node_b.remove_or_set("shared");
    node_a.insert_or_set("shared".into()).unwrap();

    node_a.sync_or_set_with(node_b.local_addr()).unwrap();

    let final_a = node_a.or_set_snapshot().elements();
    let final_b = node_b.or_set_snapshot().elements();
    assert_eq!(final_a, final_b);
    assert!(!final_a.contains("alpha"));
    assert!(final_a.contains("beta") && final_a.contains("shared"));
}

#[test]
fn test_incremental_lww_sync_tracks_peer_digests() {
    let mut rng = rand_core::OsRng;
    let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let put = |n: &MeshNode, k: &str, v: &str, ms: u64| {
        let ts = HlcTimestamp::new(ms, 0, n.peer_id());
        n.set_lww(k.into(), v.into(), ts);
        ts
    };
    let dig =
        |n: &MeshNode, peer, k: &str| n.peer_digest_snapshot(peer).and_then(|d| d.get(k).copied());

    let ts_100 = put(&node_a, "k1", "v1", 100);
    let ts_200 = put(&node_b, "k2", "v2", 200);
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    assert_eq!(dig(&node_a, node_b.peer_id(), "k2"), Some(ts_200));
    assert_eq!(dig(&node_b, node_a.peer_id(), "k1"), Some(ts_100));

    let ts_150_a = put(&node_a, "late_a", "keep", 150);
    let ts_400 = put(&node_a, "fresh_a", "new_a", 400);
    let ts_150_b = put(&node_b, "late_b", "keep", 150);
    let ts_300 = put(&node_b, "fresh_b", "new_b", 300);
    node_a.sync_lww_with(node_b.local_addr()).unwrap();

    assert_eq!(node_a.get_lww("fresh_b").as_deref(), Some("new_b"));
    assert_eq!(node_a.get_lww("late_b").as_deref(), Some("keep"));
    assert_eq!(node_b.get_lww("fresh_a").as_deref(), Some("new_a"));
    assert_eq!(node_b.get_lww("late_a").as_deref(), Some("keep"));
    assert_eq!(dig(&node_a, node_b.peer_id(), "fresh_b"), Some(ts_300));
    assert_eq!(dig(&node_a, node_b.peer_id(), "late_b"), Some(ts_150_b));
    assert_eq!(dig(&node_b, node_a.peer_id(), "fresh_a"), Some(ts_400));
    assert_eq!(dig(&node_b, node_a.peer_id(), "late_a"), Some(ts_150_a));
}

#[test]
fn test_trusted_allowlist_accepts_trusted_and_rejects_untrusted() {
    let mut rng = rand_core::OsRng;
    let id_a = PeerIdentity::generate(&mut rng);
    let id_b = PeerIdentity::generate(&mut rng);
    let id_eve = PeerIdentity::generate(&mut rng);
    let (pid_a, pid_b, pid_eve) = (id_a.peer_id(), id_b.peer_id(), id_eve.peer_id());

    let node_a =
        MeshNode::bind_with_trusted(id_a, "127.0.0.1:0", Some(HashSet::from([pid_b]))).unwrap();
    let node_b =
        MeshNode::bind_with_trusted(id_b, "127.0.0.1:0", Some(HashSet::from([pid_a]))).unwrap();
    let eve = MeshNode::bind(id_eve, "127.0.0.1:0").unwrap();

    let ts = HlcTimestamp::new(100, 0, pid_a);
    node_a.set_lww("ok".into(), "1".into(), ts);
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    node_b
        .send_file_to(node_a.local_addr(), "ok.txt", b"trusted")
        .unwrap();
    assert!(eve
        .send_file_to(node_a.local_addr(), "bad.txt", b"nope")
        .is_err());
    assert!(eve.sync_lww_with(node_a.local_addr()).is_err());
    assert_eq!(node_a.completed_file_bytes("ok.txt").unwrap(), b"trusted");
    assert!(node_a.completed_file_bytes("bad.txt").is_none());

    let out_err = node_a.sync_lww_with(eve.local_addr()).unwrap_err();
    assert!(matches!(out_err, NodeError::UntrustedPeer(p) if p == pid_eve));
}

#[test]
fn test_set_trusted_peers_updates_allowlist_dynamically() {
    let mut rng = rand_core::OsRng;
    let node_a = MeshNode::bind_with_trusted(
        PeerIdentity::generate(&mut rng),
        "127.0.0.1:0",
        Some(HashSet::new()),
    )
    .unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();

    assert!(node_b
        .send_file_to(node_a.local_addr(), "a.txt", b"hi")
        .is_err());

    node_a.set_trusted_peers(Some(HashSet::from([node_b.peer_id()])));
    node_b
        .send_file_to(node_a.local_addr(), "a.txt", b"hi")
        .unwrap();
    assert_eq!(node_a.completed_file_bytes("a.txt").unwrap(), b"hi");

    node_a.set_trusted_peers(None);
    assert!(node_a.trusted_peers().is_none());
}

#[test]
fn test_ping_peer_measures_rtt_and_enforces_allowlist() {
    let mut rng = rand_core::OsRng;
    let id_a = PeerIdentity::generate(&mut rng);
    let id_b = PeerIdentity::generate(&mut rng);
    let (pid_a, pid_b) = (id_a.peer_id(), id_b.peer_id());
    let node_a =
        MeshNode::bind_with_trusted(id_a, "127.0.0.1:0", Some(HashSet::from([pid_b]))).unwrap();
    let node_b =
        MeshNode::bind_with_trusted(id_b, "127.0.0.1:0", Some(HashSet::from([pid_a]))).unwrap();
    let eve = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();

    let rtt_ab = node_a.ping_peer(node_b.local_addr()).unwrap();
    let rtt_ba = node_b.ping_peer(node_a.local_addr()).unwrap();
    assert!(rtt_ab < 5000 && rtt_ba < 5000);
    assert_eq!(node_a.peer_rtt_snapshots().get(&pid_b), Some(&rtt_ab));
    assert_eq!(node_b.peer_rtt_snapshots().get(&pid_a), Some(&rtt_ba));

    let err = node_a.ping_peer(eve.local_addr()).unwrap_err();
    assert!(matches!(err, NodeError::UntrustedPeer(p) if p == eve.peer_id()));
    assert!(!node_a.peer_rtt_snapshots().contains_key(&eve.peer_id()));
}

#[test]
fn test_ping_peer_rejects_mismatched_pong_nonce() {
    let mut rng = rand_core::OsRng;
    let fake_id = PeerIdentity::generate(&mut rng);
    let fake_pid = fake_id.peer_id();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut enc = server_handshake(stream, &fake_id, &mut rand_core::OsRng).unwrap();
        let req: NodeMessage = serde_json::from_slice(&enc.recv_encrypted().unwrap()).unwrap();
        if let NodeMessage::Ping { nonce } = req {
            let bad = NodeMessage::Pong {
                nonce: nonce.wrapping_add(1),
            };
            enc.send_encrypted(&serde_json::to_vec(&bad).unwrap())
                .unwrap();
        }
    });
    let client = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let err = client.ping_peer(addr).unwrap_err();
    server.join().unwrap();
    assert!(matches!(err, NodeError::Protocol(_)));
    assert!(!client.peer_rtt_snapshots().contains_key(&fake_pid));
}

#[test]
fn test_lww_sync_handles_multihop_skew_and_equal_timestamps() {
    let bind = || {
        let id = PeerIdentity::generate(&mut rand_core::OsRng);
        MeshNode::bind(id, "127.0.0.1:0").unwrap()
    };
    let (node_a, node_b, node_c) = (bind(), bind(), bind());
    let put = |n: &MeshNode, k: &str, v: &str, ms: u64, author| {
        let ts = HlcTimestamp::new(ms, 0, author);
        n.set_lww(k.into(), v.into(), ts);
    };
    let get = |n: &MeshNode, k: &str| n.get_lww(k);

    // 1. Multi-hop gossip: older-authored entry from C arrives after A<->B synced at ts=200.
    put(&node_a, "init_a", "a", 200, node_a.peer_id());
    put(&node_b, "init_b", "b", 200, node_b.peer_id());
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    put(&node_c, "late_c", "from_c", 150, node_c.peer_id());
    node_b.sync_lww_with(node_c.local_addr()).unwrap();
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    assert_eq!(get(&node_a, "late_c").as_deref(), Some("from_c"));

    // 2. Clock skew: pulling ts=5000 must not hide subsequent local write at ts=1100.
    put(&node_b, "fast_b", "skew", 5000, node_b.peer_id());
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    put(&node_a, "local_a", "after_skew", 1100, node_a.peer_id());
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    assert_eq!(get(&node_b, "local_a").as_deref(), Some("after_skew"));

    // 3. Equal timestamps: second key sharing exact HlcTimestamp must still replicate.
    put(&node_a, "eq_1", "v1", 6000, node_a.peer_id());
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    put(&node_a, "eq_2", "v2", 6000, node_a.peer_id());
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    assert_eq!(get(&node_b, "eq_2").as_deref(), Some("v2"));
}

#[test]
fn test_lww_sync_reverse_initiator_propagates_tombstones() {
    let bind = || {
        let id = PeerIdentity::generate(&mut rand_core::OsRng);
        MeshNode::bind(id, "127.0.0.1:0").unwrap()
    };
    let (node_a, node_b, node_c) = (bind(), bind(), bind());
    let ts = |n: &MeshNode, ms: u64| HlcTimestamp::new(ms, 0, n.peer_id());

    node_a.set_lww("keep".into(), "1".into(), ts(&node_a, 300));
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    node_b.delete_lww("keep".into(), ts(&node_b, 350));
    node_c.set_lww("c_late".into(), "ok".into(), ts(&node_c, 150));
    node_b.sync_lww_with(node_c.local_addr()).unwrap();
    node_b.sync_lww_with(node_a.local_addr()).unwrap();

    assert_eq!(node_a.get_lww("keep"), None);
    assert_eq!(node_a.get_lww("c_late").as_deref(), Some("ok"));
}

#[test]
fn test_lww_sync_filters_known_entries_incrementally() {
    let mut rng = rand_core::OsRng;
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let probe_id = PeerIdentity::generate(&mut rng);
    let ts_old = HlcTimestamp::new(300, 0, node_b.peer_id());
    let ts_new = HlcTimestamp::new(50, 0, node_b.peer_id());
    node_b.set_lww("known_hi".into(), "v1".into(), ts_old);
    node_b.set_lww("only_new".into(), "delta".into(), ts_new);

    let stream = TcpStream::connect(node_b.local_addr()).unwrap();
    let mut enc = client_handshake(stream, &probe_id, &mut rng).unwrap();
    let known = LwwDigest::from([("known_hi".into(), ts_old)]);
    let req = serde_json::to_vec(&NodeMessage::SyncLwwRequest {
        known,
        has_more: false,
    })
    .unwrap();
    enc.send_encrypted(&req).unwrap();
    let NodeMessage::SyncLwwResponse { delta, has_more } =
        serde_json::from_slice(&enc.recv_encrypted().unwrap()).unwrap()
    else {
        panic!("expected SyncLwwResponse");
    };
    assert!(!has_more);
    assert_eq!(delta.entries().len(), 1);
    assert_eq!(delta.get(&"only_new".to_string()).unwrap(), "delta");
}

#[test]
fn test_repro_leaked_transfer_dos_and_unknown_chunk_ack() {
    let mut rng = rand_core::OsRng;
    let recv = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let rogue = PeerIdentity::generate(&mut rng);
    let legit = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let dial = || {
        let s = TcpStream::connect(recv.local_addr()).unwrap();
        client_handshake(s, &rogue, &mut rand_core::OsRng).unwrap()
    };
    let send = |c: &mut ghostmesh_net::handshake::EncryptedStream, m: &NodeMessage| {
        c.send_encrypted(&serde_json::to_vec(m).unwrap()).unwrap();
    };

    let mut s = dial();
    let chunk = NodeMessage::SendFileChunk {
        file_name: "u.bin".into(),
        chunk_index: 0,
        data: vec![1],
    };
    send(&mut s, &chunk);
    assert!(s.recv_encrypted().is_err(), "unknown chunk must not Ack");
    drop(s);

    let payload = vec![0xAB; 80 * 1024];
    for i in 0..MAX_ACTIVE_TRANSFERS {
        let m = ChunkManifest::build(format!("leak_{i}.bin"), &payload, 64 * 1024).unwrap();
        let mut conn = dial();
        send(&mut conn, &NodeMessage::SendFileManifest { manifest: m });
        let _ = conn.recv_encrypted().unwrap();
    }
    for _ in 0..40 {
        if recv.active_transfer_snapshots().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(recv.active_transfer_snapshots().is_empty());
    legit
        .send_file_to(recv.local_addr(), "legit.bin", b"ok")
        .unwrap();
}

#[test]
fn test_concurrent_peers_isolate_same_filename_transfers() {
    let mut rng = rand_core::OsRng;
    let recv = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let id_b = PeerIdentity::generate(&mut rng);
    let node_c = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let (data_b, data_c) = (vec![0xB1u8; 80 * 1024], vec![0xC2u8; 80 * 1024]);
    let man_b = ChunkManifest::build("shared.bin".into(), &data_b, 64 * 1024).unwrap();
    let stream = TcpStream::connect(recv.local_addr()).unwrap();
    let mut sb = client_handshake(stream, &id_b, &mut rng).unwrap();
    let tx = |s: &mut ghostmesh_net::handshake::EncryptedStream, m: &NodeMessage| {
        s.send_encrypted(&serde_json::to_vec(m).unwrap()).unwrap();
        let _ = s.recv_encrypted().unwrap();
    };
    let send_part = |s: &mut _, idx: usize| {
        let ch = &man_b.chunks[idx];
        let off = ch.offset as usize;
        let data = data_b[off..off + ch.length].to_vec();
        let msg = NodeMessage::SendFileChunk {
            file_name: "shared.bin".into(),
            chunk_index: idx,
            data,
        };
        tx(s, &msg);
    };

    tx(
        &mut sb,
        &NodeMessage::SendFileManifest {
            manifest: man_b.clone(),
        },
    );
    send_part(&mut sb, 0);
    node_c
        .send_file_to(recv.local_addr(), "shared.bin", &data_c)
        .unwrap();
    assert_eq!(recv.completed_file_bytes("shared.bin").unwrap(), data_c);

    send_part(&mut sb, 1);
    assert_eq!(recv.completed_file_bytes("shared.bin").unwrap(), data_b);
    assert!(recv.active_transfer_snapshots().is_empty());
}

#[test]
fn test_completed_files_bounded_and_shutdown_cancels_workers() {
    let mut rng = rand_core::OsRng;
    let recv = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let id = PeerIdentity::generate(&mut rng);
    let mut sb = client_handshake(
        TcpStream::connect(recv.local_addr()).unwrap(),
        &id,
        &mut rng,
    )
    .unwrap();
    for i in 0..(MAX_COMPLETED_FILES + 3) {
        let m = ChunkManifest::build(format!("f_{i}.bin"), &[], 64 * 1024).unwrap();
        let bytes = serde_json::to_vec(&NodeMessage::SendFileManifest { manifest: m }).unwrap();
        sb.send_encrypted(&bytes).unwrap();
        let _ = sb.recv_encrypted().unwrap();
    }
    assert_eq!(recv.completed_file_count(), MAX_COMPLETED_FILES);
    let last = format!("f_{}.bin", MAX_COMPLETED_FILES + 2);
    assert!(recv.completed_file_bytes("f_0.bin").is_none());
    assert!(recv.completed_file_bytes(&last).is_some());

    assert_eq!(recv.active_peers(), 1);
    let started = std::time::Instant::now();
    recv.shutdown();
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(recv.active_peers(), 0);
    let late = ChunkManifest::build("after.bin".into(), &[], 64 * 1024).unwrap();
    let _ = sb.send_encrypted(
        &serde_json::to_vec(&NodeMessage::SendFileManifest { manifest: late }).unwrap(),
    );
    assert!(recv.completed_file_bytes("after.bin").is_none());
}

#[test]
fn test_repro_unvalidated_ack_in_sync_and_send_file() {
    let mut rng = rand_core::OsRng;
    let client = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let ts = HlcTimestamp::new(100, 0, client.peer_id());
    client.set_lww("k1".into(), "v1".into(), ts);

    let run_mock = |f: fn(
        &mut ghostmesh_net::handshake::EncryptedStream,
        ghostmesh_core::identity::PeerId,
    )| {
        let id = PeerIdentity::generate(&mut rand_core::OsRng);
        let pid = id.peer_id();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut enc = server_handshake(s, &id, &mut rand_core::OsRng).unwrap();
            f(&mut enc, pid);
        });
        (addr, pid, h)
    };

    let (addr_lww, pid_lww, h_lww) = run_mock(|enc, _| {
        let _ = enc.recv_encrypted().unwrap();
        let empty = serde_json::json!({"SyncLwwResponse": {"delta": {"entries": {}}}});
        enc.send_encrypted(&serde_json::to_vec(&empty).unwrap())
            .unwrap();
        let _ = enc.recv_encrypted().unwrap();
        let dig = NodeMessage::SyncLwwDigestResponse {
            known: LwwDigest::new(),
            has_more: false,
        };
        enc.send_encrypted(&serde_json::to_vec(&dig).unwrap())
            .unwrap();
        let _ = enc.recv_encrypted().unwrap();
        let p = serde_json::to_vec(&NodeMessage::Pong { nonce: 1 }).unwrap();
        enc.send_encrypted(&p).unwrap();
    });
    assert!(matches!(
        client.sync_lww_with(addr_lww),
        Err(NodeError::Protocol(_))
    ));
    h_lww.join().unwrap();
    assert!(!client
        .peer_digest_snapshot(pid_lww)
        .is_some_and(|d| d.contains_key("k1")));

    let (addr_or, _, h_or) = run_mock(|enc, pid| {
        let _ = enc.recv_encrypted().unwrap();
        let resp = NodeMessage::SyncOrSetResponse {
            state: OrSet::new(pid),
        };
        enc.send_encrypted(&serde_json::to_vec(&resp).unwrap())
            .unwrap();
        let _ = enc.recv_encrypted().unwrap();
        let p = serde_json::to_vec(&NodeMessage::Pong { nonce: 2 }).unwrap();
        enc.send_encrypted(&p).unwrap();
    });
    assert!(matches!(
        client.sync_or_set_with(addr_or),
        Err(NodeError::Protocol(_))
    ));
    h_or.join().unwrap();

    for f in [
        (|enc: &mut ghostmesh_net::handshake::EncryptedStream, _| {
            let _ = enc.recv_encrypted().unwrap();
            let p = serde_json::to_vec(&NodeMessage::Pong { nonce: 3 }).unwrap();
            enc.send_encrypted(&p).unwrap();
        }) as fn(&mut _, _),
        |enc, _| {
            let _ = enc.recv_encrypted().unwrap();
            enc.send_encrypted(&serde_json::to_vec(&NodeMessage::Ack).unwrap())
                .unwrap();
            let _ = enc.recv_encrypted().unwrap();
            enc.send_encrypted(&serde_json::to_vec(&NodeMessage::Pong { nonce: 4 }).unwrap())
                .unwrap();
        },
    ] {
        let (addr_file, _, h_file) = run_mock(f);
        assert!(matches!(
            client.send_file_to(addr_file, "x.bin", b"abc"),
            Err(NodeError::Protocol(_))
        ));
        h_file.join().unwrap();
    }
}

#[test]
fn test_repro_oversized_crdt_sync_exceeds_frame_limit() {
    let mut rng = rand_core::OsRng;
    let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let val = "x".repeat(9 * 1024);
    for i in 0..260 {
        let (ka, kb) = (format!("a_{i:03}"), format!("b_{i:03}"));
        let tsa = HlcTimestamp::new(100 + i, 0, node_a.peer_id());
        let tsb = HlcTimestamp::new(100 + i, 0, node_b.peer_id());
        node_a.set_lww(ka.clone(), val.clone(), tsa);
        node_b.set_lww(kb.clone(), val.clone(), tsb);
        node_a.insert_or_set(format!("{ka}_{val}")).unwrap();
        node_b.insert_or_set(format!("{kb}_{val}")).unwrap();
    }
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    assert_eq!(node_a.lww_snapshot().entries().len(), 520);
    assert_eq!(node_b.lww_snapshot().entries().len(), 520);
    node_a.sync_or_set_with(node_b.local_addr()).unwrap();
    assert_eq!(node_a.or_set_snapshot().elements().len(), 520);
    assert_eq!(node_b.or_set_snapshot().elements().len(), 520);
}

#[test]
fn test_oversized_lww_digest_request_paginates_and_guards_continuation() {
    let mut rng = rand_core::OsRng;
    let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let pad = "k".repeat(1024);
    for i in 0..2400 {
        let ts = HlcTimestamp::new(100 + i, 0, node_a.peer_id());
        node_a.set_lww(format!("{i:04}_{pad}"), "v".into(), ts);
    }
    let ts_b = HlcTimestamp::new(5000, 0, node_b.peer_id());
    node_b.set_lww("fresh_b".into(), "ok".into(), ts_b);
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    assert_eq!(node_a.get_lww("fresh_b").as_deref(), Some("ok"));
    assert_eq!(node_b.lww_snapshot().entries().len(), 2401);

    let probe = PeerIdentity::generate(&mut rng);
    for first in [
        NodeMessage::SyncLwwRequest {
            known: LwwDigest::from([("k".into(), ts_b)]),
            has_more: true,
        },
        NodeMessage::SyncOrSetChunk {
            data: vec![1, 2, 3],
            has_more: true,
        },
    ] {
        let s = TcpStream::connect(node_b.local_addr()).unwrap();
        let mut enc = client_handshake(s, &probe, &mut rng).unwrap();
        enc.send_encrypted(&serde_json::to_vec(&first).unwrap())
            .unwrap();
        assert!(matches!(
            serde_json::from_slice(&enc.recv_encrypted().unwrap()).unwrap(),
            NodeMessage::Ack
        ));
        enc.send_encrypted(&serde_json::to_vec(&NodeMessage::Ping { nonce: 9 }).unwrap())
            .unwrap();
        assert!(enc.recv_encrypted().is_err());
    }
}

#[test]
fn test_repro_cross_session_transfer_eviction_race() {
    let mut rng = rand_core::OsRng;
    let recv = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let peer = PeerIdentity::generate(&mut rng);
    let data = vec![0xD4u8; 80 * 1024];
    let man = ChunkManifest::build("race.bin".into(), &data, 64 * 1024).unwrap();
    let dial = || {
        let s = TcpStream::connect(recv.local_addr()).unwrap();
        client_handshake(s, &peer, &mut rand_core::OsRng).unwrap()
    };
    let send = |c: &mut ghostmesh_net::handshake::EncryptedStream, m: &NodeMessage| {
        c.send_encrypted(&serde_json::to_vec(m).unwrap()).unwrap();
    };
    let chunk = |idx: usize, bytes: Vec<u8>| NodeMessage::SendFileChunk {
        file_name: "race.bin".into(),
        chunk_index: idx,
        data: bytes,
    };
    let (mut s1, mut s2, mut s3) = (dial(), dial(), dial());
    let man_msg = NodeMessage::SendFileManifest {
        manifest: man.clone(),
    };
    send(&mut s1, &man_msg);
    let _ = s1.recv_encrypted().unwrap();
    send(&mut s1, &chunk(0, data[..man.chunks[0].length].to_vec()));
    let _ = s1.recv_encrypted().unwrap();
    send(&mut s2, &chunk(1, vec![0xFF; man.chunks[1].length]));
    assert!(s2.recv_encrypted().is_err());
    assert!(recv
        .active_transfer_snapshots()
        .iter()
        .any(|t| t.peer_id == peer.peer_id() && t.file_name == "race.bin"));
    let c1 = chunk(1, data[man.chunks[1].offset as usize..].to_vec());
    send(&mut s3, &c1);
    assert!(s3.recv_encrypted().is_err());
    send(&mut s1, &c1);
    let ack: NodeMessage = serde_json::from_slice(&s1.recv_encrypted().unwrap()).unwrap();
    assert!(matches!(ack, NodeMessage::Ack));
    assert_eq!(recv.completed_file_bytes("race.bin").unwrap(), data);
    assert!(recv.active_transfer_snapshots().is_empty());
}

#[test]
fn test_repro_zero_byte_manifest_active_transfer_race() {
    let mut rng = rand_core::OsRng;
    let recv = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let peer = PeerIdentity::generate(&mut rng);
    let data = vec![0xAAu8; 80 * 1024];
    let man = ChunkManifest::build("z.bin".into(), &data, 64 * 1024).unwrap();
    let zero = ChunkManifest::build("z.bin".into(), &[], 64 * 1024).unwrap();
    let dial = || {
        let s = TcpStream::connect(recv.local_addr()).unwrap();
        client_handshake(s, &peer, &mut rand_core::OsRng).unwrap()
    };
    let send = |c: &mut ghostmesh_net::handshake::EncryptedStream, m: &NodeMessage| {
        c.send_encrypted(&serde_json::to_vec(m).unwrap()).unwrap();
    };
    let (mut s1, mut s2) = (dial(), dial());
    send(
        &mut s1,
        &NodeMessage::SendFileManifest {
            manifest: man.clone(),
        },
    );
    let _ = s1.recv_encrypted().unwrap();
    send(
        &mut s2,
        &NodeMessage::SendFileManifest {
            manifest: zero.clone(),
        },
    );
    assert!(s2.recv_encrypted().is_err());
    assert!(recv.completed_file_bytes("z.bin").is_none());
    send(&mut s1, &NodeMessage::SendFileManifest { manifest: zero });
    let ack: NodeMessage = serde_json::from_slice(&s1.recv_encrypted().unwrap()).unwrap();
    assert!(matches!(ack, NodeMessage::Ack));
    assert!(recv.active_transfer_snapshots().is_empty());
    assert!(recv.completed_file_bytes("z.bin").unwrap().is_empty());
    let c0 = NodeMessage::SendFileChunk {
        file_name: "z.bin".into(),
        chunk_index: 0,
        data: data[..man.chunks[0].length].to_vec(),
    };
    send(&mut s1, &c0);
    assert!(s1.recv_encrypted().is_err());
}

#[test]
fn test_peer_transfer_guard_drop_preserves_later_session() {
    let mut rng = rand_core::OsRng;
    let recv = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let peer = PeerIdentity::generate(&mut rng);
    let data = vec![0x55u8; 80 * 1024];
    let man = ChunkManifest::build("g.bin".into(), &data, 64 * 1024).unwrap();
    let dial = || {
        let s = TcpStream::connect(recv.local_addr()).unwrap();
        client_handshake(s, &peer, &mut rand_core::OsRng).unwrap()
    };
    let tx = |c: &mut ghostmesh_net::handshake::EncryptedStream, m: &NodeMessage| {
        c.send_encrypted(&serde_json::to_vec(m).unwrap()).unwrap();
        let _: NodeMessage = serde_json::from_slice(&c.recv_encrypted().unwrap()).unwrap();
    };
    let chunk = |idx: usize| {
        let c = &man.chunks[idx];
        NodeMessage::SendFileChunk {
            file_name: "g.bin".into(),
            chunk_index: idx,
            data: data[c.offset as usize..c.offset as usize + c.length].to_vec(),
        }
    };
    let man_msg = NodeMessage::SendFileManifest {
        manifest: man.clone(),
    };
    let (mut s1, mut s2) = (dial(), dial());
    tx(&mut s1, &man_msg);
    tx(&mut s1, &chunk(0));
    tx(&mut s1, &chunk(1));
    tx(&mut s2, &man_msg);
    tx(&mut s2, &chunk(0));
    drop(s1);
    for _ in 0..40 {
        if recv.active_peers() == 1 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(recv.active_peers(), 1);
    assert_eq!(recv.active_transfer_snapshots().len(), 1);
    tx(&mut s2, &chunk(1));
    assert_eq!(recv.completed_file_bytes("g.bin").unwrap(), data);
    assert!(recv.active_transfer_snapshots().is_empty());
}

#[test]
fn test_concurrent_shutdown_is_idempotent_and_drains_all_workers() {
    let mut rng = rand_core::OsRng;
    let recv = std::sync::Arc::new(
        MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap(),
    );
    let peer = PeerIdentity::generate(&mut rng);
    let _conns: Vec<_> = (0..3)
        .map(|_| {
            let s = TcpStream::connect(recv.local_addr()).unwrap();
            client_handshake(s, &peer, &mut rand_core::OsRng).unwrap()
        })
        .collect();
    for _ in 0..40 {
        if recv.active_peers() == 3 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(recv.active_peers(), 3);

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let (n, b) = (
                std::sync::Arc::clone(&recv),
                std::sync::Arc::clone(&barrier),
            );
            std::thread::spawn(move || {
                b.wait();
                n.shutdown();
                assert_eq!(n.active_peers(), 0);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    recv.shutdown();
    assert_eq!(recv.active_peers(), 0);
    let probe = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    assert!(probe.ping_peer(recv.local_addr()).is_err());
}

#[test]
fn test_repro_unbounded_rtts_digests_and_orset() {
    let mut rng = rand_core::OsRng;
    let node = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        for _ in 0..260 {
            let (s, _) = listener.accept().unwrap();
            let id = PeerIdentity::generate(&mut rand_core::OsRng);
            let mut enc = server_handshake(s, &id, &mut rand_core::OsRng).unwrap();
            if let NodeMessage::Ping { nonce } =
                serde_json::from_slice(&enc.recv_encrypted().unwrap()).unwrap()
            {
                let p = serde_json::to_vec(&NodeMessage::Pong { nonce }).unwrap();
                enc.send_encrypted(&p).unwrap();
            }
        }
    });
    for _ in 0..260 {
        node.ping_peer(addr).unwrap();
    }
    srv.join().unwrap();
    assert!(node.peer_rtt_snapshots().len() <= 256);

    let rogue = PeerIdentity::generate(&mut rng);
    let pid = rogue.peer_id();
    let mut enc = client_handshake(
        TcpStream::connect(node.local_addr()).unwrap(),
        &rogue,
        &mut rng,
    )
    .unwrap();
    let ts = HlcTimestamp::new(1, 0, pid);
    let known: LwwDigest = (0..64).map(|i| (format!("k{i}"), ts)).collect();
    let req = NodeMessage::SyncLwwRequest {
        known,
        has_more: false,
    };
    enc.send_encrypted(&serde_json::to_vec(&req).unwrap())
        .unwrap();
    let _ = enc.recv_encrypted().unwrap();
    assert!(node.peer_digest_snapshot(pid).is_none());

    let mut big_or = OrSet::new(pid);
    for i in 0..2049 {
        big_or.insert(format!("e{i}"));
    }
    let resp = NodeMessage::SyncOrSetResponse { state: big_or };
    enc.send_encrypted(&serde_json::to_vec(&resp).unwrap())
        .unwrap();
    assert!(enc.recv_encrypted().is_err());
    assert_eq!(node.or_set_snapshot().record_count(), 0);
}

#[test]
fn test_completed_snapshots_cache_manifest_meta_and_drain() {
    let mut rng = rand_core::OsRng;
    let sender = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let recv = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let payload = vec![0xCDu8; 80 * 1024];
    let man_full = ChunkManifest::build("a_full.bin".into(), &payload, 64 * 1024).unwrap();
    let man_empty = ChunkManifest::build("b_empty.bin".into(), &[], 64 * 1024).unwrap();

    sender
        .send_file_to(recv.local_addr(), "a_full.bin", &payload)
        .unwrap();
    sender
        .send_file_to(recv.local_addr(), "b_empty.bin", &[])
        .unwrap();

    let snaps = recv.completed_snapshots();
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].file_name, "a_full.bin");
    assert_eq!(snaps[0].total_bytes, payload.len() as u64);
    assert_eq!(snaps[0].chunk_count, 2);
    assert_eq!(snaps[0].root_hash, man_full.root_hash);
    assert_eq!(snaps[1].file_name, "b_empty.bin");
    assert_eq!(snaps[1].total_bytes, 0);
    assert_eq!(snaps[1].chunk_count, 0);
    assert_eq!(snaps[1].root_hash, man_empty.root_hash);

    let drained = recv.drain_completed_files();
    assert_eq!(drained.len(), 2);
    assert_eq!(recv.completed_file_count(), 0);
    assert!(recv.completed_snapshots().is_empty());
}

#[test]
fn test_completed_handler_persists_burst_and_allows_concurrent_reads() {
    use ghostmesh_net::node::CompletedHandler;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};

    let mut rng = rand_core::OsRng;
    let sender = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let saved: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let node_ref: Arc<OnceLock<Arc<MeshNode>>> = Arc::new(OnceLock::new());
    let (saved_cb, node_cb) = (Arc::clone(&saved), Arc::clone(&node_ref));
    let handler: CompletedHandler = Arc::new(move |name, bytes| {
        if let Some(n) = node_cb.get() {
            assert_eq!(n.completed_file_count(), 0);
            assert!(n.completed_snapshots().is_empty());
        }
        saved_cb
            .lock()
            .unwrap()
            .insert(name.to_string(), bytes.to_vec());
        Ok(())
    });
    let recv = Arc::new(
        MeshNode::bind_with_completed_handler(
            PeerIdentity::generate(&mut rng),
            "127.0.0.1:0",
            None,
            handler,
        )
        .unwrap(),
    );
    let _ = node_ref.set(Arc::clone(&recv));

    let total = MAX_COMPLETED_FILES + 12;
    let chunked = vec![0x5Au8; 70 * 1024];
    for i in 0..total {
        let data: &[u8] = if i == 0 {
            &chunked
        } else if i % 2 == 0 {
            b""
        } else {
            b"item"
        };
        sender
            .send_file_to(recv.local_addr(), &format!("b_{i}.bin"), data)
            .unwrap();
    }
    let guard = saved.lock().unwrap();
    assert_eq!(guard.len(), total);
    assert_eq!(guard.get("b_0.bin").map(Vec::len), Some(chunked.len()));
    assert_eq!(guard.get("b_2.bin").map(Vec::len), Some(0));
    assert_eq!(recv.completed_file_count(), 0);
}

#[test]
fn test_completed_handler_error_suppresses_ack_and_restores_fifo() {
    use ghostmesh_net::node::CompletedHandler;
    use std::sync::Arc;

    let mut rng = rand_core::OsRng;
    let sender = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let recv = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let fail_handler: CompletedHandler =
        Arc::new(|name, _| Err(NodeError::Protocol(format!("reject {name}"))));
    recv.set_completed_handler(Some(fail_handler));

    assert!(sender
        .send_file_to(recv.local_addr(), "empty.bin", &[])
        .is_err());
    assert!(sender
        .send_file_to(recv.local_addr(), "chunk.bin", b"payload")
        .is_err());
    assert_eq!(recv.completed_file_count(), 0);
    assert!(recv.active_transfer_snapshots().is_empty());

    recv.set_completed_handler(None);
    sender
        .send_file_to(recv.local_addr(), "ok.bin", b"stored")
        .unwrap();
    assert_eq!(
        recv.completed_file_bytes("ok.bin").as_deref(),
        Some(&b"stored"[..])
    );
}

#[test]
fn test_repro_oversized_sync_lww_response_rejected() {
    let mut rng = rand_core::OsRng;
    let (node, rogue) = (
        MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap(),
        PeerIdentity::generate(&mut rng),
    );
    let ts = HlcTimestamp::new(1, 0, rogue.peer_id());
    let mut big = LwwMap::new();
    for i in 0..4097 {
        big.set(format!("k{i}"), "1".into(), ts);
    }
    let dial = || {
        let s = TcpStream::connect(node.local_addr()).unwrap();
        client_handshake(s, &rogue, &mut rand_core::OsRng).unwrap()
    };
    let mut enc = dial();
    let msg = NodeMessage::SyncLwwResponse {
        delta: big.clone(),
        has_more: false,
    };
    enc.send_encrypted(&serde_json::to_vec(&msg).unwrap())
        .unwrap();
    assert!(enc.recv_encrypted().is_err() && node.lww_snapshot().entries().is_empty());

    let mut enc = dial();
    let mut chunk = LwwMap::new();
    chunk.set("f".into(), "x".repeat(1_500_000), ts);
    let batch = serde_json::to_vec(&NodeMessage::SyncLwwResponse {
        delta: chunk,
        has_more: true,
    })
    .unwrap();
    let rounds = (MAX_CRDT_SYNC_BYTES / 1_500_000) + 2;
    let ok =
        (0..rounds).all(|_| enc.send_encrypted(&batch).is_ok() && enc.recv_encrypted().is_ok());
    assert!(!ok && node.lww_snapshot().get(&"f".into()).is_none());
}

#[test]
fn test_repro_client_lww_pull_cap_and_restart_divergence() {
    let mut rng = rand_core::OsRng;
    let node = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let (srv_id, listener) = (
        PeerIdentity::generate(&mut rng),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    );
    let addr = listener.local_addr().unwrap();
    let mut big = LwwMap::new();
    let ts = HlcTimestamp::new(1, 0, srv_id.peer_id());
    for i in 0..4097 {
        big.set(format!("k{i}"), "1".into(), ts);
    }
    let h = std::thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        let mut s_enc = server_handshake(s, &srv_id, &mut rand_core::OsRng).unwrap();
        let _ = s_enc.recv_encrypted().unwrap();
        let resp = NodeMessage::SyncLwwResponse {
            delta: big,
            has_more: false,
        };
        s_enc
            .send_encrypted(&serde_json::to_vec(&resp).unwrap())
            .unwrap();
    });
    assert!(matches!(
        node.sync_lww_with(addr),
        Err(NodeError::Protocol(_))
    ));
    h.join().unwrap();
    assert!(node.lww_snapshot().entries().is_empty());

    let id_b = PeerIdentity::generate(&mut rng);
    let seed_b = id_b.seed_bytes();
    let b1 = MeshNode::bind(id_b, "127.0.0.1:0").unwrap();
    node.set_lww("k1".into(), "v1".into(), ts);
    node.sync_lww_with(b1.local_addr()).unwrap();
    assert_eq!(b1.get_lww("k1").as_deref(), Some("v1"));
    b1.shutdown();
    drop(b1);

    let b2 = MeshNode::bind(PeerIdentity::from_seed(&seed_b), "127.0.0.1:0").unwrap();
    node.sync_lww_with(b2.local_addr()).unwrap();
    assert_eq!(b2.get_lww("k1").as_deref(), Some("v1"));
}

#[test]
fn test_lww_multibatch_response_caps() {
    let mut rng = rand_core::OsRng;
    let (node, rogue) = (
        MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap(),
        PeerIdentity::generate(&mut rng),
    );
    let ts = HlcTimestamp::new(10, 0, rogue.peer_id());
    let make_map = |start: usize, end: usize| {
        let mut m = LwwMap::new();
        for i in start..end {
            m.set(format!("m{i}"), "v".into(), ts);
        }
        m
    };
    let s = TcpStream::connect(node.local_addr()).unwrap();
    let mut enc = client_handshake(s, &rogue, &mut rng).unwrap();
    let b1 = NodeMessage::SyncLwwResponse {
        delta: make_map(0, 3000),
        has_more: true,
    };
    enc.send_encrypted(&serde_json::to_vec(&b1).unwrap())
        .unwrap();
    assert!(matches!(
        serde_json::from_slice(&enc.recv_encrypted().unwrap()).unwrap(),
        NodeMessage::Ack
    ));
    let b2 = NodeMessage::SyncLwwResponse {
        delta: make_map(3000, 4100),
        has_more: false,
    };
    enc.send_encrypted(&serde_json::to_vec(&b2).unwrap())
        .unwrap();
    assert!(enc.recv_encrypted().is_err() && node.lww_snapshot().entries().is_empty());
}

#[test]
fn test_lww_incremental_push_filters_against_session_digest() {
    let mut rng = rand_core::OsRng;
    let node = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let ts = HlcTimestamp::new(10, 0, node.peer_id());
    let (srv_id, listener) = (
        PeerIdentity::generate(&mut rng),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    );
    let addr = listener.local_addr().unwrap();
    node.set_lww("k1".into(), "v1".into(), ts);
    node.set_lww("k2".into(), "v2".into(), ts);
    let h = std::thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        let mut s_enc = server_handshake(s, &srv_id, &mut rand_core::OsRng).unwrap();
        let _ = s_enc.recv_encrypted().unwrap();
        let empty = NodeMessage::SyncLwwResponse {
            delta: LwwMap::new(),
            has_more: false,
        };
        s_enc
            .send_encrypted(&serde_json::to_vec(&empty).unwrap())
            .unwrap();
        let _ = s_enc.recv_encrypted().unwrap();
        let dig = NodeMessage::SyncLwwDigestResponse {
            known: LwwDigest::from([("k1".into(), ts)]),
            has_more: false,
        };
        s_enc
            .send_encrypted(&serde_json::to_vec(&dig).unwrap())
            .unwrap();
        let pushed: NodeMessage = serde_json::from_slice(&s_enc.recv_encrypted().unwrap()).unwrap();
        s_enc
            .send_encrypted(&serde_json::to_vec(&NodeMessage::Ack).unwrap())
            .unwrap();
        let NodeMessage::SyncLwwResponse { delta, .. } = pushed else {
            panic!("expected push");
        };
        assert_eq!(delta.entries().len(), 1);
        assert_eq!(delta.get(&"k2".into()).map(String::as_str), Some("v2"));
    });
    node.sync_lww_with(addr).unwrap();
    h.join().unwrap();
}

#[test]
fn test_lww_response_empty_has_more_and_continuation_guards() {
    let mut rng = rand_core::OsRng;
    let (node, rogue) = (
        MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap(),
        PeerIdentity::generate(&mut rng),
    );
    let dial = || {
        let s = TcpStream::connect(node.local_addr()).unwrap();
        client_handshake(s, &rogue, &mut rand_core::OsRng).unwrap()
    };
    let mut e1 = dial();
    let empty_more = NodeMessage::SyncLwwResponse {
        delta: LwwMap::new(),
        has_more: true,
    };
    e1.send_encrypted(&serde_json::to_vec(&empty_more).unwrap())
        .unwrap();
    assert!(e1.recv_encrypted().is_err());

    let mut e2 = dial();
    let mut one = LwwMap::new();
    one.set(
        "k".into(),
        "v".into(),
        HlcTimestamp::new(1, 0, rogue.peer_id()),
    );
    let part = NodeMessage::SyncLwwResponse {
        delta: one,
        has_more: true,
    };
    e2.send_encrypted(&serde_json::to_vec(&part).unwrap())
        .unwrap();
    assert!(matches!(
        serde_json::from_slice(&e2.recv_encrypted().unwrap()).unwrap(),
        NodeMessage::Ack
    ));
    e2.send_encrypted(&serde_json::to_vec(&NodeMessage::Ping { nonce: 7 }).unwrap())
        .unwrap();
    assert!(e2.recv_encrypted().is_err() && node.lww_snapshot().entries().is_empty());
}

#[test]
fn test_repro_wire_rejects_poisoned_hlc_timestamps() {
    let mut rng = rand_core::OsRng;
    let (node, rogue) = (
        MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap(),
        PeerIdentity::generate(&mut rng),
    );
    let poisoned = HlcTimestamp::new(u64::MAX, u16::MAX, rogue.peer_id());
    let dial = || {
        let s = TcpStream::connect(node.local_addr()).unwrap();
        client_handshake(s, &rogue, &mut rand_core::OsRng).unwrap()
    };
    let mut enc = dial();
    let req = NodeMessage::SyncLwwRequest {
        known: LwwDigest::from([("k".into(), poisoned)]),
        has_more: false,
    };
    enc.send_encrypted(&serde_json::to_vec(&req).unwrap())
        .unwrap();
    assert!(enc.recv_encrypted().is_err());

    let mut enc = dial();
    let mut delta = LwwMap::new();
    delta.set("k".into(), "poison".into(), poisoned);
    let resp = NodeMessage::SyncLwwResponse {
        delta,
        has_more: false,
    };
    enc.send_encrypted(&serde_json::to_vec(&resp).unwrap())
        .unwrap();
    assert!(enc.recv_encrypted().is_err() && node.lww_snapshot().entries().is_empty());
}

#[test]
fn test_wire_client_pull_and_digest_reject_poisoned_hlc() {
    let mut rng = rand_core::OsRng;
    let node = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let spawn_reply = |poison_digest: bool| {
        let srv_id = PeerIdentity::generate(&mut rand_core::OsRng);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut enc = server_handshake(s, &srv_id, &mut rand_core::OsRng).unwrap();
            let _ = enc.recv_encrypted().unwrap();
            let bad = HlcTimestamp::new(u64::MAX / 2 + 1, 0, srv_id.peer_id());
            let mut delta = LwwMap::new();
            if !poison_digest {
                delta.set("k".into(), "v".into(), bad);
            }
            let r1 = NodeMessage::SyncLwwResponse {
                delta,
                has_more: false,
            };
            enc.send_encrypted(&serde_json::to_vec(&r1).unwrap())
                .unwrap();
            if poison_digest {
                let _ = enc.recv_encrypted().unwrap();
                let r2 = NodeMessage::SyncLwwDigestResponse {
                    known: LwwDigest::from([("k".into(), bad)]),
                    has_more: false,
                };
                enc.send_encrypted(&serde_json::to_vec(&r2).unwrap())
                    .unwrap();
            }
        });
        (addr, h)
    };
    for poison_digest in [false, true] {
        let (addr, h) = spawn_reply(poison_digest);
        assert!(matches!(
            node.sync_lww_with(addr),
            Err(NodeError::Protocol(_))
        ));
        h.join().unwrap();
    }
    assert!(node.lww_snapshot().entries().is_empty());
}
