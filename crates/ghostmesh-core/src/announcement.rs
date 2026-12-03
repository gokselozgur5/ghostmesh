use crate::identity::{IdentityError, PeerId, PeerIdentity};
use ed25519_dalek::{Signature, Verifier, VerifyingKey, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when validating a peer announcement against a time window.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AnnouncementError {
    /// Underlying Ed25519 key, length, or signature verification failed.
    #[error("identity verification failed: {0}")]
    Identity(#[from] IdentityError),
    /// Announcement timestamp is older than the allowed age window.
    #[error("announcement expired: age {age_ms}ms exceeds max {max_age_ms}ms")]
    Expired { age_ms: u64, max_age_ms: u64 },
    /// Announcement timestamp is further in the future than the allowed clock skew.
    #[error("announcement timestamp skew exceeded: skew {skew_ms}ms exceeds max {max_skew_ms}ms")]
    FutureSkew { skew_ms: u64, max_skew_ms: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerAnnouncement {
    pub peer_id: PeerId,
    pub verifying_key_bytes: [u8; PUBLIC_KEY_LENGTH],
    pub timestamp_ms: u64,
    pub signature: Vec<u8>,
}

impl PeerAnnouncement {
    fn signing_payload(
        peer_id: &PeerId,
        verifying_key_bytes: &[u8; PUBLIC_KEY_LENGTH],
        timestamp_ms: u64,
    ) -> [u8; 72] {
        let mut payload = [0u8; 72];
        payload[..32].copy_from_slice(&peer_id.0);
        payload[32..64].copy_from_slice(verifying_key_bytes);
        payload[64..72].copy_from_slice(&timestamp_ms.to_be_bytes());
        payload
    }

    pub fn new(identity: &PeerIdentity, timestamp_ms: u64) -> Self {
        let verifying_key_bytes = identity.verifying_key().to_bytes();
        let peer_id = identity.peer_id();
        let payload = Self::signing_payload(&peer_id, &verifying_key_bytes, timestamp_ms);

        let sig = identity.sign(&payload);
        Self {
            peer_id,
            verifying_key_bytes,
            timestamp_ms,
            signature: sig.to_vec(),
        }
    }

    pub fn verify(&self) -> Result<(), IdentityError> {
        let vk = VerifyingKey::from_bytes(&self.verifying_key_bytes)
            .map_err(|_| IdentityError::InvalidLength)?;
        if self.peer_id != PeerId::from_verifying_key(&vk) {
            return Err(IdentityError::SignatureVerificationFailed);
        }

        let payload = Self::signing_payload(&self.peer_id, &self.verifying_key_bytes, self.timestamp_ms);

        if self.signature.len() != SIGNATURE_LENGTH {
            return Err(IdentityError::InvalidLength);
        }
        let sig_arr: [u8; SIGNATURE_LENGTH] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidLength)?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(&payload, &sig)
            .map_err(|_| IdentityError::SignatureVerificationFailed)
    }

    /// Verifies the announcement signature and ensures `timestamp_ms` is within
    /// `max_age_ms` behind or `max_skew_ms` ahead of `now_ms`.
    pub fn verify_within_window(
        &self,
        now_ms: u64,
        max_age_ms: u64,
        max_skew_ms: u64,
    ) -> Result<(), AnnouncementError> {
        self.verify()?;

        let age_ms = now_ms.saturating_sub(self.timestamp_ms);
        if age_ms > max_age_ms {
            return Err(AnnouncementError::Expired { age_ms, max_age_ms });
        }

        let skew_ms = self.timestamp_ms.saturating_sub(now_ms);
        if skew_ms > max_skew_ms {
            return Err(AnnouncementError::FutureSkew {
                skew_ms,
                max_skew_ms,
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_accepts_valid_and_rejects_tampered_fields() {
        let id = PeerIdentity::from_seed(&[7u8; 32]);
        let ann = PeerAnnouncement::new(&id, 1_000);
        assert!(ann.verify().is_ok());

        let mut bad_peer = ann.clone();
        bad_peer.peer_id.0[0] ^= 0xFF;
        assert_eq!(bad_peer.verify(), Err(IdentityError::SignatureVerificationFailed));

        let mut bad_ts = ann.clone();
        bad_ts.timestamp_ms += 1;
        assert_eq!(bad_ts.verify(), Err(IdentityError::SignatureVerificationFailed));

        let mut bad_sig_len = ann.clone();
        bad_sig_len.signature.pop();
        assert_eq!(bad_sig_len.verify(), Err(IdentityError::InvalidLength));

        let mut bad_sig = ann;
        bad_sig.signature[0] ^= 0x01;
        assert_eq!(bad_sig.verify(), Err(IdentityError::SignatureVerificationFailed));
    }

    #[test]
    fn verify_within_window_enforces_age_and_skew_bounds() {
        let id = PeerIdentity::from_seed(&[7u8; 32]);
        let ann = PeerAnnouncement::new(&id, 5_000);

        assert!(ann.verify_within_window(5_000, 1_000, 500).is_ok());
        assert!(ann.verify_within_window(6_000, 1_000, 500).is_ok());
        assert_eq!(
            ann.verify_within_window(6_001, 1_000, 500),
            Err(AnnouncementError::Expired { age_ms: 1_001, max_age_ms: 1_000 })
        );
        assert!(ann.verify_within_window(4_500, 1_000, 500).is_ok());
        assert_eq!(
            ann.verify_within_window(4_499, 1_000, 500),
            Err(AnnouncementError::FutureSkew { skew_ms: 501, max_skew_ms: 500 })
        );
    }

    #[test]
    fn verify_within_window_propagates_identity_error_and_handles_zero_window() {
        let id = PeerIdentity::from_seed(&[9u8; 32]);
        let mut ann = PeerAnnouncement::new(&id, 0);
        assert!(ann.verify_within_window(0, 0, 0).is_ok());

        ann.signature.clear();
        assert_eq!(
            ann.verify_within_window(0, 0, 0),
            Err(AnnouncementError::Identity(IdentityError::InvalidLength))
        );
    }

    #[test]
    fn verify_within_window_accepts_exact_age_boundary() {
        let id = PeerIdentity::from_seed(&[12u8; 32]);
        let ann = PeerAnnouncement::new(&id, 10_000);
        assert!(ann.verify_within_window(12_500, 2_500, 0).is_ok());
    }

    #[test]
    fn verify_within_window_accepts_exact_skew_boundary() {
        let id = PeerIdentity::from_seed(&[13u8; 32]);
        let ann = PeerAnnouncement::new(&id, 10_000);
        assert!(ann.verify_within_window(9_250, 0, 750).is_ok());
    }

    #[test]
    fn verify_rejects_tampered_timestamp() {
        let id = PeerIdentity::from_seed(&[14u8; 32]);
        let mut ann = PeerAnnouncement::new(&id, 10_000);
        ann.timestamp_ms += 1;
        assert_eq!(ann.verify(), Err(IdentityError::SignatureVerificationFailed));
    }

    #[test]
    fn verify_rejects_tampered_peer_id() {
        let id = PeerIdentity::from_seed(&[15u8; 32]);
        let other = PeerIdentity::from_seed(&[16u8; 32]);
        let mut ann = PeerAnnouncement::new(&id, 10_000);
        ann.peer_id = other.peer_id();
        assert_eq!(ann.verify(), Err(IdentityError::SignatureVerificationFailed));
    }
}
