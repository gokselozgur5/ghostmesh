//! LWW-Map and OR-Set CRDT synchronization helpers.

use super::{lock_recover, touch_lru_peer, MAX_PEER_DIGEST_KEYS, MAX_PEER_DIGEST_PEERS};
use ghostmesh_core::crdt::{HlcTimestamp, LwwMap};
use ghostmesh_core::identity::PeerId;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;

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

pub(super) fn record_peer_digest_with_limits(
    digests: &Mutex<PeerDigests>,
    order: &Mutex<VecDeque<PeerId>>,
    peer: PeerId,
    incoming: &LwwDigest,
    (max_peers, max_keys): (usize, usize),
) {
    if incoming.is_empty() || max_peers == 0 || max_keys == 0 {
        return;
    }
    let mut map = lock_recover(digests);
    let mut fifo = lock_recover(order);
    let entry = touch_lru_peer(&mut map, &mut fifo, peer, max_peers);
    for (k, &ts) in incoming {
        if let Some(cur) = entry.get_mut(k) {
            *cur = (*cur).max(ts);
        } else {
            while entry.len() >= max_keys {
                entry.pop_first();
            }
            entry.insert(k.clone(), ts);
        }
    }
}

pub(super) fn record_peer_digest(
    digests: &Mutex<PeerDigests>,
    order: &Mutex<VecDeque<PeerId>>,
    peer: PeerId,
    incoming: &LwwDigest,
) {
    let limits = (MAX_PEER_DIGEST_PEERS, MAX_PEER_DIGEST_KEYS);
    record_peer_digest_with_limits(digests, order, peer, incoming, limits);
}

pub(super) fn reset_peer_digest(
    digests: &Mutex<PeerDigests>,
    order: &Mutex<VecDeque<PeerId>>,
    peer: PeerId,
    fresh: &LwwDigest,
) {
    lock_recover(digests).remove(&peer);
    lock_recover(order).retain(|p| *p != peer);
    record_peer_digest(digests, order, peer, fresh);
}
