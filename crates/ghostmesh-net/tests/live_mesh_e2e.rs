use ghostmesh_core::crdt::{HlcTimestamp, OrSet};
use ghostmesh_core::identity::PeerIdentity;
use ghostmesh_core::transfer::ChunkManifest;
use ghostmesh_net::handshake::{client_handshake, server_handshake};
use ghostmesh_net::node::{
    LwwDigest, MeshNode, NodeError, NodeMessage, MAX_ACTIVE_TRANSFERS, MAX_COMPLETED_FILES,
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

    node_a
        .lww_map
        .lock()
        .unwrap()
        .set("title".into(), "Mesh v1".into(), ts1);
    node_b
        .lww_map
        .lock()
        .unwrap()
        .set("title".into(), "Mesh v2".into(), ts2);
    node_b
        .lww_map
        .lock()
        .unwrap()
        .set("status".into(), "active".into(), ts1);

    node_a.sync_lww_with(node_b.local_addr()).unwrap();

    let map_a = node_a.lww_map.lock().unwrap();
    let map_b = node_b.lww_map.lock().unwrap();

    assert_eq!(map_a.get(&"title".to_string()).unwrap(), "Mesh v2");
    assert_eq!(map_b.get(&"title".to_string()).unwrap(), "Mesh v2");
    assert_eq!(map_a.get(&"status".to_string()).unwrap(), "active");
    assert_eq!(map_b.get(&"status".to_string()).unwrap(), "active");
}

#[test]
fn test_three_node_multi_hop_crdt_convergence() {
    let mut rng = rand_core::OsRng;
    let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_c = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();

    let ts_a = HlcTimestamp::new(100, 0, node_a.peer_id());
    let ts_c = HlcTimestamp::new(100, 0, node_c.peer_id());

    node_a
        .lww_map
        .lock()
        .unwrap()
        .set("node_a_key".into(), "from_a".into(), ts_a);
    node_c
        .lww_map
        .lock()
        .unwrap()
        .set("node_c_key".into(), "from_c".into(), ts_c);

    // Sync A <-> B
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    // Sync B <-> C
    node_b.sync_lww_with(node_c.local_addr()).unwrap();
    // Sync A <-> B again so A receives C's delta through B!
    node_a.sync_lww_with(node_b.local_addr()).unwrap();

    let map_a = node_a.lww_map.lock().unwrap();
    let map_b = node_b.lww_map.lock().unwrap();
    let map_c = node_c.lww_map.lock().unwrap();

    assert_eq!(map_a.get(&"node_c_key".to_string()).unwrap(), "from_c");
    assert_eq!(map_b.get(&"node_a_key".to_string()).unwrap(), "from_a");
    assert_eq!(map_c.get(&"node_a_key".to_string()).unwrap(), "from_a");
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

    node_a.or_set.lock().unwrap().insert("alpha".into());
    node_a.or_set.lock().unwrap().insert("shared".into());
    node_b.or_set.lock().unwrap().insert("beta".into());

    node_a.sync_or_set_with(node_b.local_addr()).unwrap();

    let elems_a = node_a.or_set.lock().unwrap().elements();
    let elems_b = node_b.or_set.lock().unwrap().elements();
    assert_eq!(elems_a, elems_b);
    assert!(elems_a.contains("alpha") && elems_a.contains("beta") && elems_a.contains("shared"));

    node_b.or_set.lock().unwrap().remove(&"alpha".to_string());
    node_b.or_set.lock().unwrap().remove(&"shared".to_string());
    node_a.or_set.lock().unwrap().insert("shared".into());

    node_a.sync_or_set_with(node_b.local_addr()).unwrap();

    let final_a = node_a.or_set.lock().unwrap().elements();
    let final_b = node_b.or_set.lock().unwrap().elements();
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
        n.lww_map.lock().unwrap().set(k.into(), v.into(), ts);
        ts
    };
    let dig = |n: &MeshNode, peer, k: &str| {
        n.peer_lww_digests
            .lock()
            .unwrap()
            .get(&peer)
            .and_then(|d| d.get(k).copied())
    };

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

    let map_a = node_a.lww_map.lock().unwrap();
    let map_b = node_b.lww_map.lock().unwrap();
    assert_eq!(
        map_a.get(&"fresh_b".into()).map(String::as_str),
        Some("new_b")
    );
    assert_eq!(map_a.get(&"late_b".to_string()).unwrap(), "keep");
    assert_eq!(
        map_b.get(&"fresh_a".into()).map(String::as_str),
        Some("new_a")
    );
    assert_eq!(map_b.get(&"late_a".to_string()).unwrap(), "keep");
    drop((map_a, map_b));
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
    node_a
        .lww_map
        .lock()
        .unwrap()
        .set("ok".into(), "1".into(), ts);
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
    assert_eq!(node_a.peer_rtts.lock().unwrap().get(&pid_b), Some(&rtt_ab));
    assert_eq!(node_b.peer_rtts.lock().unwrap().get(&pid_a), Some(&rtt_ba));

    let err = node_a.ping_peer(eve.local_addr()).unwrap_err();
    assert!(matches!(err, NodeError::UntrustedPeer(p) if p == eve.peer_id()));
    assert!(!node_a
        .peer_rtts
        .lock()
        .unwrap()
        .contains_key(&eve.peer_id()));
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
    assert!(!client.peer_rtts.lock().unwrap().contains_key(&fake_pid));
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
        n.lww_map.lock().unwrap().set(k.into(), v.into(), ts);
    };
    let get = |n: &MeshNode, k: &str| n.lww_map.lock().unwrap().get(&k.to_string()).cloned();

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

    node_a
        .lww_map
        .lock()
        .unwrap()
        .set("keep".into(), "1".into(), ts(&node_a, 300));
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    node_b
        .lww_map
        .lock()
        .unwrap()
        .delete("keep".into(), ts(&node_b, 350));
    node_c
        .lww_map
        .lock()
        .unwrap()
        .set("c_late".into(), "ok".into(), ts(&node_c, 150));
    node_b.sync_lww_with(node_c.local_addr()).unwrap();
    node_b.sync_lww_with(node_a.local_addr()).unwrap();

    let map_a = node_a.lww_map.lock().unwrap();
    assert_eq!(map_a.get(&"keep".to_string()), None);
    assert_eq!(map_a.get(&"c_late".to_string()).unwrap(), "ok");
}

#[test]
fn test_lww_sync_filters_known_entries_incrementally() {
    let mut rng = rand_core::OsRng;
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let probe_id = PeerIdentity::generate(&mut rng);
    let ts_old = HlcTimestamp::new(300, 0, node_b.peer_id());
    let ts_new = HlcTimestamp::new(50, 0, node_b.peer_id());
    {
        let mut map = node_b.lww_map.lock().unwrap();
        map.set("known_hi".into(), "v1".into(), ts_old);
        map.set("only_new".into(), "delta".into(), ts_new);
    }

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
        if recv.transfer_states.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(recv.transfer_states.lock().unwrap().is_empty());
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
    assert!(recv.transfer_states.lock().unwrap().is_empty());
}

#[test]
fn test_reassemble_error_cleans_transfer_state() {
    let mut rng = rand_core::OsRng;
    let recv = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let id_b = PeerIdentity::generate(&mut rng);
    let data = b"payload";
    let man = ChunkManifest::build("bad_root.bin".into(), data, 64 * 1024).unwrap();
    let mut sb = client_handshake(
        TcpStream::connect(recv.local_addr()).unwrap(),
        &id_b,
        &mut rng,
    )
    .unwrap();
    let msg = NodeMessage::SendFileManifest { manifest: man };
    sb.send_encrypted(&serde_json::to_vec(&msg).unwrap())
        .unwrap();
    let _ = sb.recv_encrypted().unwrap();

    recv.transfer_states
        .lock()
        .unwrap()
        .get_mut(&(id_b.peer_id(), "bad_root.bin".into()))
        .unwrap()
        .manifest
        .root_hash = [0xFF; 32];
    let chunk = NodeMessage::SendFileChunk {
        file_name: "bad_root.bin".into(),
        chunk_index: 0,
        data: data.to_vec(),
    };
    sb.send_encrypted(&serde_json::to_vec(&chunk).unwrap())
        .unwrap();
    assert!(sb.recv_encrypted().is_err());
    assert!(recv.transfer_states.lock().unwrap().is_empty());
    assert!(recv.completed_file_bytes("bad_root.bin").is_none());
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
    client
        .lww_map
        .lock()
        .unwrap()
        .set("k1".into(), "v1".into(), ts);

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
        let p = serde_json::to_vec(&NodeMessage::Pong { nonce: 1 }).unwrap();
        enc.send_encrypted(&p).unwrap();
    });
    assert!(matches!(
        client.sync_lww_with(addr_lww),
        Err(NodeError::Protocol(_))
    ));
    h_lww.join().unwrap();
    assert!(!client
        .peer_lww_digests
        .lock()
        .unwrap()
        .get(&pid_lww)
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
        node_a
            .lww_map
            .lock()
            .unwrap()
            .set(ka.clone(), val.clone(), tsa);
        node_b
            .lww_map
            .lock()
            .unwrap()
            .set(kb.clone(), val.clone(), tsb);
        node_a.or_set.lock().unwrap().insert(format!("{ka}_{val}"));
        node_b.or_set.lock().unwrap().insert(format!("{kb}_{val}"));
    }
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    assert_eq!(node_a.lww_map.lock().unwrap().entries().len(), 520);
    assert_eq!(node_b.lww_map.lock().unwrap().entries().len(), 520);
    node_a.sync_or_set_with(node_b.local_addr()).unwrap();
    assert_eq!(node_a.or_set.lock().unwrap().elements().len(), 520);
    assert_eq!(node_b.or_set.lock().unwrap().elements().len(), 520);
}

#[test]
fn test_oversized_lww_digest_request_paginates_and_guards_continuation() {
    let mut rng = rand_core::OsRng;
    let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
    let pad = "k".repeat(1024);
    for i in 0..2400 {
        let ts = HlcTimestamp::new(100 + i, 0, node_a.peer_id());
        node_a
            .lww_map
            .lock()
            .unwrap()
            .set(format!("{i:04}_{pad}"), "v".into(), ts);
    }
    let ts_b = HlcTimestamp::new(5000, 0, node_b.peer_id());
    node_b
        .lww_map
        .lock()
        .unwrap()
        .set("fresh_b".into(), "ok".into(), ts_b);
    node_a.sync_lww_with(node_b.local_addr()).unwrap();
    assert_eq!(
        node_a
            .lww_map
            .lock()
            .unwrap()
            .get(&"fresh_b".to_string())
            .map(String::as_str),
        Some("ok")
    );
    assert_eq!(node_b.lww_map.lock().unwrap().entries().len(), 2401);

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
        .transfer_states
        .lock()
        .unwrap()
        .contains_key(&(peer.peer_id(), "race.bin".into())));
    let c1 = chunk(1, data[man.chunks[1].offset as usize..].to_vec());
    send(&mut s3, &c1);
    assert!(s3.recv_encrypted().is_err());
    send(&mut s1, &c1);
    let ack: NodeMessage = serde_json::from_slice(&s1.recv_encrypted().unwrap()).unwrap();
    assert!(matches!(ack, NodeMessage::Ack));
    assert_eq!(recv.completed_file_bytes("race.bin").unwrap(), data);
    assert!(recv.transfer_states.lock().unwrap().is_empty());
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
    assert!(recv.transfer_states.lock().unwrap().is_empty());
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
    assert_eq!(recv.transfer_states.lock().unwrap().len(), 1);
    tx(&mut s2, &chunk(1));
    assert_eq!(recv.completed_file_bytes("g.bin").unwrap(), data);
    assert!(recv.transfer_states.lock().unwrap().is_empty());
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
    assert!(node.peer_rtts.lock().unwrap().len() <= 256);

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
    assert!(!node.peer_lww_digests.lock().unwrap().contains_key(&pid));

    let mut big_or = OrSet::new(pid);
    for i in 0..2049 {
        big_or.insert(format!("e{i}"));
    }
    let resp = NodeMessage::SyncOrSetResponse { state: big_or };
    enc.send_encrypted(&serde_json::to_vec(&resp).unwrap())
        .unwrap();
    assert!(enc.recv_encrypted().is_err());
    assert_eq!(node.or_set.lock().unwrap().record_count(), 0);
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
