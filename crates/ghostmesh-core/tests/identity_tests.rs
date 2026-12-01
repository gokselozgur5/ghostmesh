use ghostmesh_core::identity::*;
use ghostmesh_core::PeerAnnouncement;

#[test]
fn deterministic_seed_peer_id() {
    let seed = [7u8; 32];
    let p1 = PeerIdentity::from_seed(&seed);
    let p2 = PeerIdentity::from_seed(&seed);
    assert_eq!(p1.peer_id(), p2.peer_id());
    assert_eq!(p1.verifying_key(), p2.verifying_key());
}

#[test]
fn hex_roundtrip() {
    let seed = [42u8; 32];
    let identity = PeerIdentity::from_seed(&seed);
    let hex = identity.peer_id().to_hex();
    let decoded = PeerId::from_hex(&hex).expect("valid hex");
    assert_eq!(identity.peer_id(), decoded);
}

#[test]
fn announcement_sign_and_verify() {
    let seed = [11u8; 32];
    let identity = PeerIdentity::from_seed(&seed);
    let announcement = PeerAnnouncement::new(&identity, 1700000000000);
    assert!(announcement.verify().is_ok());

    let mut tampered = announcement.clone();
    tampered.timestamp_ms += 1;
    assert_eq!(
        tampered.verify().unwrap_err(),
        IdentityError::SignatureVerificationFailed
    );
}

#[test]
fn from_hex_rejects_multibyte_utf8_without_panicking() {
    let multibyte = format!("a{}b", "\u{00e9}".repeat(31));
    assert_eq!(multibyte.len(), 64);
    assert!(matches!(
        PeerId::from_hex(&multibyte),
        Err(IdentityError::HexDecode(_))
    ));
}

#[test]
fn from_hex_rejects_leading_plus_sign() {
    let plus_prefixed = "+0".repeat(32);
    assert_eq!(plus_prefixed.len(), 64);
    assert!(matches!(
        PeerId::from_hex(&plus_prefixed),
        Err(IdentityError::HexDecode(_))
    ));
}

#[test]
fn announcement_window_accepts_valid_and_exact_boundaries() {
    let identity = PeerIdentity::from_seed(&[21u8; 32]);
    let now_ms = 1_700_000_000_000u64;
    let max_age_ms = 30_000u64;
    let max_skew_ms = 5_000u64;

    let current = PeerAnnouncement::new(&identity, now_ms);
    assert_eq!(current.verify_within_window(now_ms, 0, 0), Ok(()));
    assert_eq!(
        current.verify_within_window(now_ms, max_age_ms, max_skew_ms),
        Ok(())
    );

    let past_edge = PeerAnnouncement::new(&identity, now_ms - max_age_ms);
    assert_eq!(
        past_edge.verify_within_window(now_ms, max_age_ms, max_skew_ms),
        Ok(())
    );

    let future_edge = PeerAnnouncement::new(&identity, now_ms + max_skew_ms);
    assert_eq!(
        future_edge.verify_within_window(now_ms, max_age_ms, max_skew_ms),
        Ok(())
    );
}

#[test]
fn announcement_window_handles_u64_saturation_bounds() {
    let identity = PeerIdentity::from_seed(&[22u8; 32]);
    let min_ts = PeerAnnouncement::new(&identity, 0);
    let max_ts = PeerAnnouncement::new(&identity, u64::MAX);

    assert_eq!(min_ts.verify_within_window(u64::MAX, u64::MAX, 0), Ok(()));
    assert_eq!(max_ts.verify_within_window(0, 0, u64::MAX), Ok(()));
}
