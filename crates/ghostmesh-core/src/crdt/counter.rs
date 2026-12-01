use crate::identity::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Convergent positive-negative CRDT counter keyed by [`PeerId`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PNCounter {
    #[serde(with = "peer_map")]
    increments: BTreeMap<PeerId, u64>,
    #[serde(with = "peer_map")]
    decrements: BTreeMap<PeerId, u64>,
}

impl PNCounter {
    /// Creates a new empty [`PNCounter`] with zero value.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments the counter for `peer` by `delta`, saturating at `u64::MAX`.
    pub fn increment(&mut self, peer: PeerId, delta: u64) {
        add_saturating(&mut self.increments, peer, delta);
    }

    /// Decrements the counter for `peer` by `delta`, saturating at `u64::MAX`.
    pub fn decrement(&mut self, peer: PeerId, delta: u64) {
        add_saturating(&mut self.decrements, peer, delta);
    }

    /// Returns the net counter value across all peers using saturating arithmetic.
    pub fn value(&self) -> i128 {
        sum_saturating(&self.increments).saturating_sub(sum_saturating(&self.decrements))
    }

    /// Merges another replica state into `self` via component-wise maximum.
    pub fn merge(&mut self, other: &Self) {
        merge_maps(&mut self.increments, &other.increments);
        merge_maps(&mut self.decrements, &other.decrements);
    }
}

fn add_saturating(map: &mut BTreeMap<PeerId, u64>, peer: PeerId, delta: u64) {
    if delta > 0 {
        let entry = map.entry(peer).or_insert(0);
        *entry = entry.saturating_add(delta);
    }
}

fn sum_saturating(map: &BTreeMap<PeerId, u64>) -> i128 {
    map.values()
        .fold(0_i128, |acc, &v| acc.saturating_add(i128::from(v)))
}

fn merge_maps(target: &mut BTreeMap<PeerId, u64>, source: &BTreeMap<PeerId, u64>) {
    for (&peer, &count) in source {
        let entry = target.entry(peer).or_insert(0);
        *entry = (*entry).max(count);
    }
}

mod peer_map {
    use crate::identity::PeerId;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<PeerId, u64>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        let pairs: Vec<(PeerId, u64)> = map.iter().map(|(&p, &v)| (p, v)).collect();
        pairs.serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<BTreeMap<PeerId, u64>, D::Error> {
        let pairs = Vec::<(PeerId, u64)>::deserialize(de)?;
        let mut map = BTreeMap::new();
        for (peer, count) in pairs.into_iter().filter(|(_, c)| *c > 0) {
            let entry = map.entry(peer).or_insert(0);
            *entry = (*entry).max(count);
        }
        Ok(map)
    }
}
