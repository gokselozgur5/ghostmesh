//! LWW-Map and OR-Set CRDT synchronization helpers.

use ghostmesh_core::crdt::{HlcTimestamp, LwwMap};
use ghostmesh_core::identity::PeerId;
use std::collections::{BTreeMap, HashMap};

pub type LwwDigest = BTreeMap<String, HlcTimestamp>;
pub(super) type PeerDigests = HashMap<PeerId, LwwDigest>;

pub(super) fn lww_summary(map: &LwwMap<String, String>) -> LwwDigest {
    map.entries()
        .iter()
        .map(|(k, e)| (k.clone(), e.timestamp))
        .collect()
}

pub(super) fn lww_delta_against(
    map: &LwwMap<String, String>,
    known: &LwwDigest,
) -> LwwMap<String, String> {
    let mut delta = LwwMap::new();
    for (k, entry) in map.entries() {
        if known.get(k).is_none_or(|ts| entry.timestamp > *ts) {
            match &entry.value {
                Some(v) => delta.set(k.clone(), v.clone(), entry.timestamp),
                None => delta.delete(k.clone(), entry.timestamp),
            }
        }
    }
    delta
}
