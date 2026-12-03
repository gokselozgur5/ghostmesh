use ghostmesh_core::identity::PeerIdentity;
use ghostmesh_net::discovery::*;
use std::net::{SocketAddr, UdpSocket};

fn sample_peer(seed: u8, addr: &str, tcp_port: u16, timestamp_ms: u64) -> DiscoveredPeer {
    DiscoveredPeer {
        peer_id: PeerIdentity::from_seed(&[seed; 32]).peer_id().to_hex(),
        addr: addr.parse::<SocketAddr>().unwrap(),
        tcp_port,
        timestamp_ms,
    }
}

#[test]
fn test_discovery_beacon_encode_decode_roundtrip() {
    let mut rng = rand_core::OsRng;
    let identity = PeerIdentity::generate(&mut rng);
    let beacon = DiscoveryBeacon::new(&identity, 9876, 1700000000);

    let encoded = beacon.encode().unwrap();
    let decoded = DiscoveryBeacon::decode(&encoded).unwrap();

    assert_eq!(decoded.announcement.peer_id, identity.peer_id());
    assert_eq!(decoded.tcp_port, 9876);
}

#[test]
fn test_loopback_udp_beacon_exchange() {
    let mut rng = rand_core::OsRng;
    let sender_id = PeerIdentity::generate(&mut rng);
    let beacon = DiscoveryBeacon::new(&sender_id, 8080, 1700000000);

    let receiver_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let receiver_addr = receiver_socket.local_addr().unwrap();

    let sender_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    beacon
        .send_beacon(&sender_socket, &receiver_addr.to_string())
        .unwrap();

    let mut buf = [0u8; 1024];
    let (received_beacon, _) = DiscoveryBeacon::recv_beacon(&receiver_socket, &mut buf).unwrap();

    assert_eq!(received_beacon.announcement.peer_id, sender_id.peer_id());
    assert_eq!(received_beacon.tcp_port, 8080);
}

#[test]
fn test_mutated_tcp_port_fails_decode() {
    let mut rng = rand_core::OsRng;
    let identity = PeerIdentity::generate(&mut rng);
    let beacon = DiscoveryBeacon::new(&identity, 8080, 1700000000);
    let encoded = beacon.encode().unwrap();

    let mut json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    json["tcp_port"] = serde_json::json!(9999);
    let tampered = serde_json::to_vec(&json).unwrap();

    let result = DiscoveryBeacon::decode(&tampered);
    assert!(result.is_err(), "tampered tcp_port must fail verification");
}

#[test]
fn test_beacon_verify_within_skew_accepts_bounds_and_rejects_stale_or_future() {
    let mut rng = rand_core::OsRng;
    let identity = PeerIdentity::generate(&mut rng);
    let beacon = DiscoveryBeacon::new(&identity, 7000, 10_000);

    assert!(beacon.verify_within_skew(10_000, 500).is_ok());
    assert!(beacon.verify_within_skew(10_500, 500).is_ok());
    assert!(beacon.verify_within_skew(9_500, 500).is_ok());

    let stale = beacon.verify_within_skew(10_501, 500).unwrap_err();
    assert!(matches!(
        stale,
        DiscoveryError::TimestampSkew {
            timestamp_ms: 10_000,
            now_ms: 10_501,
            max_skew_ms: 500
        }
    ));

    let future = beacon.verify_within_skew(9_499, 500).unwrap_err();
    assert!(matches!(
        future,
        DiscoveryError::TimestampSkew {
            timestamp_ms: 10_000,
            now_ms: 9_499,
            max_skew_ms: 500
        }
    ));
}

#[test]
fn test_discovery_cache_ttl_expiry_and_upsert_refresh() {
    let mut cache = DiscoveryCache::new(5_000, 4);
    let p1 = sample_peer(1, "127.0.0.1:45454", 7001, 1_000);
    cache.upsert(p1.clone(), 1_000);

    assert_eq!(cache.prune_expired(5_999), 0);
    assert_eq!(cache.active_peers(5_999), vec![p1.clone()]);
    assert_eq!(cache.prune_expired(6_000), 1);
    assert!(cache.is_empty());

    cache.upsert(p1, 6_000);
    let mut refreshed = sample_peer(1, "127.0.0.2:45455", 7002, 8_000);
    refreshed.peer_id = refreshed.peer_id.to_uppercase();
    cache.upsert(refreshed.clone(), 8_000);

    assert_eq!(cache.len(), 1);
    let active = cache.active_peers(11_500);
    assert_eq!(active, vec![refreshed]);
}

#[test]
fn test_discovery_cache_bounded_eviction_and_zero_capacity() {
    let mut cache = DiscoveryCache::new(10_000, 2);
    let p1 = sample_peer(1, "127.0.0.1:45454", 7001, 100);
    let p2 = sample_peer(2, "127.0.0.1:45455", 7002, 200);
    let p3 = sample_peer(3, "127.0.0.1:45456", 7003, 300);

    cache.upsert(p1.clone(), 100);
    cache.upsert(p2.clone(), 200);
    cache.upsert(p1.clone(), 250);
    cache.upsert(p3.clone(), 300);

    let active_ids: Vec<String> = cache
        .active_peers(300)
        .into_iter()
        .map(|p| p.peer_id)
        .collect();
    assert_eq!(active_ids.len(), 2);
    assert!(active_ids.contains(&p1.peer_id));
    assert!(active_ids.contains(&p3.peer_id));
    assert!(!active_ids.contains(&p2.peer_id));

    let mut same_ts = DiscoveryCache::new(10_000, 2);
    same_ts.upsert(p1.clone(), 500);
    same_ts.upsert(p2, 500);
    same_ts.upsert(p1.clone(), 500);
    same_ts.upsert(p3.clone(), 500);
    let remaining: Vec<String> = same_ts
        .active_peers(500)
        .into_iter()
        .map(|p| p.peer_id)
        .collect();
    assert_eq!(remaining.len(), 2);
    assert!(remaining.contains(&p1.peer_id));
    assert!(remaining.contains(&p3.peer_id));

    let mut zero_cap = DiscoveryCache::new(10_000, 0);
    zero_cap.upsert(p1, 100);
    assert!(zero_cap.is_empty());
    assert!(zero_cap.active_peers(100).is_empty());
}

#[test]
fn test_loopback_udp_beacon_skew_guard_feeds_discovery_cache() {
    let mut rng = rand_core::OsRng;
    let id = PeerIdentity::generate(&mut rng);
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let recv_addr = receiver.local_addr().unwrap().to_string();

    DiscoveryBeacon::new(&id, 9100, 1_000)
        .send_beacon(&sender, &recv_addr)
        .unwrap();
    DiscoveryBeacon::new(&id, 9100, 20_000)
        .send_beacon(&sender, &recv_addr)
        .unwrap();

    let mut cache = DiscoveryCache::new(5_000, 4);
    let mut buf = [0u8; 1024];
    let now_ms = 20_250;
    for _ in 0..2 {
        let (beacon, src) = DiscoveryBeacon::recv_beacon(&receiver, &mut buf).unwrap();
        if beacon.verify_within_skew(now_ms, 1_000).is_ok() {
            cache.upsert(
                DiscoveredPeer {
                    peer_id: beacon.announcement.peer_id.to_hex(),
                    addr: src,
                    tcp_port: beacon.tcp_port,
                    timestamp_ms: beacon.announcement.timestamp_ms,
                },
                now_ms,
            );
        }
    }

    let active = cache.active_peers(21_000);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].timestamp_ms, 20_000);
}

#[test]
fn test_beacon_decode_rejects_tampered_port_signature_and_bad_length() {
    let mut rng = rand_core::OsRng;
    let id = PeerIdentity::generate(&mut rng);
    let mut beacon = DiscoveryBeacon::new(&id, 7777, 12_345);

    beacon.port_signature[0] ^= 0xff;
    let tampered_bytes = beacon.encode().unwrap();
    assert!(matches!(
        DiscoveryBeacon::decode(&tampered_bytes),
        Err(DiscoveryError::Identity(
            ghostmesh_core::identity::IdentityError::SignatureVerificationFailed
        ))
    ));

    beacon.port_signature.pop();
    let short_sig_bytes = beacon.encode().unwrap();
    assert!(matches!(
        DiscoveryBeacon::decode(&short_sig_bytes),
        Err(DiscoveryError::Identity(
            ghostmesh_core::identity::IdentityError::InvalidLength
        ))
    ));
}

#[test]
fn test_beacon_decode_rejects_announcement_timestamp_tampering() {
    let mut rng = rand_core::OsRng;
    let id = PeerIdentity::generate(&mut rng);
    let mut beacon = DiscoveryBeacon::new(&id, 8888, 50_000);
    beacon.announcement.timestamp_ms = 50_001;

    let bytes = beacon.encode().unwrap();
    assert!(matches!(
        DiscoveryBeacon::decode(&bytes),
        Err(DiscoveryError::Identity(
            ghostmesh_core::identity::IdentityError::SignatureVerificationFailed
        ))
    ));
}
