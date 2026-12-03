use ghostmesh_core::identity::*;
use ghostmesh_core::{AnnouncementError, PeerAnnouncement};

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

#[test]
fn announcement_window_rejects_expired_and_future_skewed() {
    let identity = PeerIdentity::from_seed(&[23u8; 32]);
    let now_ms = 1_700_000_000_000u64;
    let max_age_ms = 30_000u64;
    let max_skew_ms = 5_000u64;

    let expired = PeerAnnouncement::new(&identity, now_ms - max_age_ms - 1);
    assert_eq!(
        expired.verify_within_window(now_ms, max_age_ms, max_skew_ms),
        Err(AnnouncementError::Expired {
            age_ms: max_age_ms + 1,
            max_age_ms,
        })
    );

    let skewed = PeerAnnouncement::new(&identity, now_ms + max_skew_ms + 1);
    assert_eq!(
        skewed.verify_within_window(now_ms, max_age_ms, max_skew_ms),
        Err(AnnouncementError::FutureSkew {
            skew_ms: max_skew_ms + 1,
            max_skew_ms,
        })
    );

    let min_ts = PeerAnnouncement::new(&identity, 0);
    assert_eq!(
        min_ts.verify_within_window(u64::MAX, 1_000, 1_000),
        Err(AnnouncementError::Expired {
            age_ms: u64::MAX,
            max_age_ms: 1_000,
        })
    );

    let max_ts = PeerAnnouncement::new(&identity, u64::MAX);
    assert_eq!(
        max_ts.verify_within_window(0, 1_000, 1_000),
        Err(AnnouncementError::FutureSkew {
            skew_ms: u64::MAX,
            max_skew_ms: 1_000,
        })
    );
}

#[test]
fn announcement_window_rejects_tampered_before_window_check() {
    let identity = PeerIdentity::from_seed(&[24u8; 32]);
    let now_ms = 1_700_000_000_000u64;

    let mut bad_sig = PeerAnnouncement::new(&identity, now_ms);
    bad_sig.signature[0] ^= 0xff;
    assert_eq!(
        bad_sig.verify_within_window(now_ms, 30_000, 5_000),
        Err(AnnouncementError::Identity(
            IdentityError::SignatureVerificationFailed
        ))
    );

    let mut bad_ts = PeerAnnouncement::new(&identity, now_ms - 60_000);
    bad_ts.timestamp_ms = now_ms;
    assert_eq!(
        bad_ts.verify_within_window(now_ms, 30_000, 5_000),
        Err(AnnouncementError::Identity(
            IdentityError::SignatureVerificationFailed
        ))
    );

    let mut expired_tampered = PeerAnnouncement::new(&identity, now_ms - 60_000);
    expired_tampered.signature[0] ^= 0xff;
    assert_eq!(
        expired_tampered.verify_within_window(now_ms, 30_000, 5_000),
        Err(AnnouncementError::Identity(
            IdentityError::SignatureVerificationFailed
        ))
    );

    let mut truncated = PeerAnnouncement::new(&identity, now_ms + 60_000);
    truncated.signature.pop();
    assert_eq!(
        truncated.verify_within_window(now_ms, 30_000, 5_000),
        Err(AnnouncementError::Identity(IdentityError::InvalidLength))
    );
}

#[test]
fn peer_identity_seed_determinism_and_domain_separation() {
    let id_a1 = PeerIdentity::from_seed(&[1u8; 32]);
    let id_a2 = PeerIdentity::from_seed(&[1u8; 32]);
    let id_b = PeerIdentity::from_seed(&[2u8; 32]);

    assert_eq!(id_a1.peer_id(), id_a2.peer_id());
    assert_ne!(id_a1.peer_id(), id_b.peer_id());
    assert_eq!(
        PeerId::from_verifying_key(&id_a1.verifying_key()),
        id_a1.peer_id()
    );
}

#[test]
fn peer_id_hex_display_and_parse_roundtrip() {
    let id = PeerIdentity::from_seed(&[9u8; 32]).peer_id();
    let hex_str = id.to_string();
    let parsed = PeerId::from_hex(&hex_str).unwrap();
    assert_eq!(parsed, id);
    assert_eq!(hex_str.len(), 64);
}

#[test]
fn peer_identity_rejects_tampered_message_signature() {
    let id = PeerIdentity::from_seed(&[11u8; 32]);
    let sig_bytes = id.sign(b"original-payload");
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    assert!(id.verifying_key().verify_strict(b"original-payload", &sig).is_ok());
    assert!(id.verifying_key().verify_strict(b"tampered-payload", &sig).is_err());
}

#[test]
fn peer_id_to_hex_matches_display() {
    let id = PeerIdentity::from_seed(&[13u8; 32]).peer_id();
    let hex = id.to_hex();
    assert_eq!(hex.len(), 64);
    assert_eq!(hex, id.to_string());
}

#[test]
fn peer_id_rejects_invalid_hex_length() {
    assert!(PeerId::from_hex("abcd").is_err());
    assert!(PeerId::from_hex("").is_err());
}

#[test]
fn peer_id_rejects_non_hex_characters() {
    let invalid = "z".repeat(64);
    assert!(PeerId::from_hex(&invalid).is_err());
}

#[test]
fn peer_identity_rejects_signature_under_wrong_key() {
    let signer = PeerIdentity::from_seed(&[21u8; 32]);
    let other = PeerIdentity::from_seed(&[22u8; 32]);
    let sig_bytes = signer.sign(b"auth-token");
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    assert!(other.verifying_key().verify_strict(b"auth-token", &sig).is_err());
}
