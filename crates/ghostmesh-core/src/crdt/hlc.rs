use crate::identity::PeerId;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum HlcError {
    #[error("hlc timestamp overflow")]
    Overflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HlcTimestamp {
    pub physical_ms: u64,
    pub logical: u16,
    pub peer_id: PeerId,
}

impl HlcTimestamp {
    pub fn new(physical_ms: u64, logical: u16, peer_id: PeerId) -> Self {
        Self {
            physical_ms,
            logical,
            peer_id,
        }
    }

    fn advance_step(physical_ms: u64, base_logical: u16, peer_id: PeerId) -> Option<Self> {
        if let Some(logical) = base_logical.checked_add(1) {
            Some(Self {
                physical_ms,
                logical,
                peer_id,
            })
        } else {
            physical_ms.checked_add(1).map(|physical_ms| Self {
                physical_ms,
                logical: 0,
                peer_id,
            })
        }
    }

    pub fn checked_tick(&self, now_ms: u64, peer_id: PeerId) -> Result<Self, HlcError> {
        if now_ms > self.physical_ms {
            Ok(Self {
                physical_ms: now_ms,
                logical: 0,
                peer_id,
            })
        } else {
            Self::advance_step(self.physical_ms, self.logical, peer_id).ok_or(HlcError::Overflow)
        }
    }

    pub fn tick(&self, now_ms: u64, peer_id: PeerId) -> Self {
        self.checked_tick(now_ms, peer_id)
            .unwrap_or_else(|_| (*self).max(Self::new(u64::MAX, u16::MAX, peer_id)))
    }

    pub fn checked_merge(
        &self,
        remote: &Self,
        now_ms: u64,
        peer_id: PeerId,
    ) -> Result<Self, HlcError> {
        let max_phys = self.physical_ms.max(remote.physical_ms).max(now_ms);
        let base_logical = if max_phys == self.physical_ms && max_phys == remote.physical_ms {
            self.logical.max(remote.logical)
        } else if max_phys == self.physical_ms {
            self.logical
        } else if max_phys == remote.physical_ms {
            remote.logical
        } else {
            return Ok(Self {
                physical_ms: max_phys,
                logical: 0,
                peer_id,
            });
        };

        Self::advance_step(max_phys, base_logical, peer_id).ok_or(HlcError::Overflow)
    }

    pub fn merge(&self, remote: &Self, now_ms: u64, peer_id: PeerId) -> Self {
        self.checked_merge(remote, now_ms, peer_id)
            .unwrap_or_else(|_| {
                (*self)
                    .max(*remote)
                    .max(Self::new(u64::MAX, u16::MAX, peer_id))
            })
    }
}

impl Ord for HlcTimestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.physical_ms
            .cmp(&other.physical_ms)
            .then_with(|| self.logical.cmp(&other.logical))
            .then_with(|| self.peer_id.0.cmp(&other.peer_id.0))
    }
}

impl PartialOrd for HlcTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hlc_tick_and_merge_do_not_wrap_at_u64_max() {
        let p1 = PeerId([1u8; 32]);
        let p2 = PeerId([2u8; 32]);
        let sat = HlcTimestamp::new(u64::MAX, u16::MAX, p1);
        let ticked = sat.tick(u64::MAX, p1);
        assert!(ticked >= sat && ticked.logical == u16::MAX);
        let merged = sat.merge(&HlcTimestamp::new(u64::MAX, u16::MAX, p2), u64::MAX, p1);
        assert!(merged >= sat && merged.logical == u16::MAX);
    }

    #[test]
    fn checked_hlc_overflow_and_cross_peer_monotonicity() {
        let p1 = PeerId([1u8; 32]);
        let p2 = PeerId([2u8; 32]);
        let near = HlcTimestamp::new(u64::MAX - 1, u16::MAX, p1);
        assert_eq!(
            near.checked_tick(0, p1),
            Ok(HlcTimestamp::new(u64::MAX, 0, p1))
        );
        let sat_p2 = HlcTimestamp::new(u64::MAX, u16::MAX, p2);
        assert_eq!(sat_p2.checked_tick(u64::MAX, p1), Err(HlcError::Overflow));
        assert_eq!(
            near.checked_merge(&sat_p2, u64::MAX, p1),
            Err(HlcError::Overflow)
        );
        assert!(sat_p2.tick(u64::MAX, p1) >= sat_p2);
        assert!(near.merge(&sat_p2, u64::MAX, p1) >= sat_p2);
    }
}
