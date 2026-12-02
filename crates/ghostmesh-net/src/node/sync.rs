//! LWW-Map and OR-Set CRDT synchronization helpers.

use super::session::{SessionPending, SessionState};
use super::{
    expect_ack, json_byte_len, lock_recover, recv_msg, send_msg, touch_lru_peer,
    validate_lww_map, MeshNode, NodeError, NodeMessage, MAX_CRDT_SYNC_BYTES, MAX_LWW_ENTRIES,
    MAX_ORSET_ENTRIES, MAX_PEER_DIGEST_KEYS, MAX_PEER_DIGEST_PEERS, MAX_SYNC_BATCH_BYTES,
    ORSET_CHUNK_RAW_BYTES,
};
use crate::handshake::EncryptedStream;
use ghostmesh_core::crdt::{HlcTimestamp, LwwMap, OrSet};
use ghostmesh_core::identity::PeerId;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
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

pub(super) fn batch_entries<I, K, V, C, F>(
    iter: I,
    max_bytes: usize,
    mut push: F,
) -> Result<Vec<C>, NodeError>
where
    I: IntoIterator<Item = (K, V)>,
    K: Serialize,
    V: Serialize,
    C: Default,
    F: FnMut(&mut C, K, V),
{
    let budget = max_bytes.saturating_sub(128).max(1);
    let (mut batches, mut cur, mut bytes, mut count) = (Vec::new(), C::default(), 0usize, 0usize);
    for (k, v) in iter {
        let entry_bytes = json_byte_len(&(&k, &v))? + 1;
        if count > 0 && bytes + entry_bytes > budget {
            batches.push(std::mem::take(&mut cur));
            bytes = 0;
            count = 0;
        }
        push(&mut cur, k, v);
        bytes += entry_bytes;
        count += 1;
    }
    if count > 0 || batches.is_empty() {
        batches.push(cur);
    }
    Ok(batches)
}

pub(super) fn split_lww_digest_batches(
    digest: &LwwDigest,
    max_bytes: usize,
) -> Result<Vec<LwwDigest>, NodeError> {
    batch_entries(
        digest.iter().map(|(k, &ts)| (k.clone(), ts)),
        max_bytes,
        |b: &mut LwwDigest, k, ts| {
            b.insert(k, ts);
        },
    )
}

pub(super) fn split_lww_map_batches(
    map: &LwwMap<String, String>,
    max_bytes: usize,
) -> Result<Vec<LwwMap<String, String>>, NodeError> {
    batch_entries(
        map.entries().iter().map(|(k, e)| (k.clone(), e.clone())),
        max_bytes,
        |b: &mut LwwMap<String, String>, k, e| match e.value {
            Some(v) => b.set(k, v, e.timestamp),
            None => b.delete(k, e.timestamp),
        },
    )
}

pub(super) fn send_lww_digest_batches(
    enc: &mut EncryptedStream,
    digest: &LwwDigest,
    shutdown: Option<&AtomicBool>,
    build: impl Fn(LwwDigest, bool) -> NodeMessage,
) -> Result<(), NodeError> {
    let batches = split_lww_digest_batches(digest, MAX_SYNC_BATCH_BYTES)?;
    let total = batches.len();
    for (idx, batch) in batches.into_iter().enumerate() {
        if shutdown.is_some_and(|s| s.load(Ordering::SeqCst)) {
            return Ok(());
        }
        let has_more = idx + 1 < total;
        send_msg(enc, &build(batch, has_more))?;
        if has_more {
            expect_ack(enc)?;
        }
    }
    Ok(())
}

pub(super) fn recv_lww_digest(
    enc: &mut EncryptedStream,
    mut acc: LwwDigest,
) -> Result<LwwDigest, NodeError> {
    let mut bytes = 0usize;
    loop {
        let NodeMessage::SyncLwwDigestResponse { known, has_more } = recv_msg(enc)? else {
            return Err(NodeError::Protocol("expected SyncLwwDigestResponse".into()));
        };
        bytes = bytes.saturating_add(json_byte_len(&known)?);
        if (known.is_empty() && has_more)
            || bytes > MAX_CRDT_SYNC_BYTES
            || known.len() > MAX_LWW_ENTRIES
        {
            return Err(NodeError::Protocol("invalid SyncLwwDigestResponse".into()));
        }
        for (k, ts) in known {
            acc.entry(k).and_modify(|c| *c = (*c).max(ts)).or_insert(ts);
        }
        if acc.len() > MAX_LWW_ENTRIES {
            return Err(NodeError::Protocol("LWW digest capacity exceeded".into()));
        }
        if !has_more {
            return Ok(acc);
        }
        send_msg(enc, &NodeMessage::Ack)?;
    }
}

pub(super) fn send_or_set_payload(
    enc: &mut EncryptedStream,
    state: &OrSet<String>,
    ack_final: bool,
    shutdown: Option<&AtomicBool>,
) -> Result<(), NodeError> {
    let encoded = serde_json::to_vec(state)?;
    if encoded.len() + 128 <= MAX_SYNC_BATCH_BYTES {
        let msg = NodeMessage::SyncOrSetResponse {
            state: state.clone(),
        };
        send_msg(enc, &msg)?;
        if ack_final {
            expect_ack(enc)?;
        }
        return Ok(());
    }
    let chunks: Vec<&[u8]> = encoded.chunks(ORSET_CHUNK_RAW_BYTES).collect();
    let total = chunks.len();
    for (idx, chunk) in chunks.into_iter().enumerate() {
        if shutdown.is_some_and(|s| s.load(Ordering::SeqCst)) {
            return Ok(());
        }
        let has_more = idx + 1 < total;
        let msg = NodeMessage::SyncOrSetChunk {
            data: chunk.to_vec(),
            has_more,
        };
        send_msg(enc, &msg)?;
        if has_more || ack_final {
            expect_ack(enc)?;
        }
    }
    Ok(())
}

pub(super) fn recv_or_set_payload(enc: &mut EncryptedStream) -> Result<OrSet<String>, NodeError> {
    let (mut buf, mut has_more) = match recv_msg(enc)? {
        NodeMessage::SyncOrSetResponse { state } => return Ok(state),
        NodeMessage::SyncOrSetChunk { data, has_more } => {
            if (data.is_empty() && has_more) || data.len() > MAX_CRDT_SYNC_BYTES {
                return Err(NodeError::Protocol("invalid SyncOrSetChunk".into()));
            }
            (data, has_more)
        }
        _ => return Err(NodeError::Protocol("expected SyncOrSetResponse".into())),
    };
    while has_more {
        send_msg(enc, &NodeMessage::Ack)?;
        let (data, more) = match recv_msg(enc)? {
            NodeMessage::SyncOrSetChunk { data, has_more } => (data, has_more),
            _ => return Err(NodeError::Protocol("expected SyncOrSetChunk".into())),
        };
        if (data.is_empty() && more) || buf.len() + data.len() > MAX_CRDT_SYNC_BYTES {
            return Err(NodeError::Protocol("oversized OrSet sync payload".into()));
        }
        buf.extend_from_slice(&data);
        has_more = more;
    }
    Ok(serde_json::from_slice(&buf)?)
}

pub(super) fn or_set_entries(set: &OrSet<String>) -> usize {
    set.record_count().saturating_add(set.tombstone_count())
}

pub(super) fn validate_or_set(set: &OrSet<String>, max_entries: usize) -> Result<(), NodeError> {
    if or_set_entries(set) > max_entries {
        return Err(NodeError::Protocol("oversized OrSet state".into()));
    }
    Ok(())
}

pub(super) fn merge_or_set_guard(
    guard: &mut OrSet<String>,
    incoming: OrSet<String>,
    max_entries: usize,
) -> Result<(), NodeError> {
    validate_or_set(&incoming, max_entries)?;
    if or_set_entries(guard).saturating_add(or_set_entries(&incoming)) <= max_entries {
        guard.merge(incoming);
        return Ok(());
    }
    let mut candidate = guard.clone();
    candidate.merge(incoming);
    if or_set_entries(&candidate) > max_entries {
        return Err(NodeError::Protocol("OrSet capacity exceeded".into()));
    }
    *guard = candidate;
    Ok(())
}

pub(super) fn merge_or_set_bounded(
    target: &Mutex<OrSet<String>>,
    incoming: OrSet<String>,
    max_entries: usize,
) -> Result<(), NodeError> {
    validate_or_set(&incoming, max_entries)?;
    merge_or_set_guard(&mut lock_recover(target), incoming, max_entries)
}

pub(super) fn merge_lww_guard(
    guard: &mut LwwMap<String, String>,
    incoming: LwwMap<String, String>,
    max_entries: usize,
) -> Result<(), NodeError> {
    validate_lww_map(&incoming)?;
    if incoming.entries().len() > max_entries {
        return Err(NodeError::Protocol("oversized LWW state".into()));
    }
    let new_keys = incoming
        .entries()
        .keys()
        .filter(|k| !guard.entries().contains_key(*k))
        .count();
    if guard.entries().len().saturating_add(new_keys) > max_entries {
        return Err(NodeError::Protocol("LWW capacity exceeded".into()));
    }
    guard.merge(incoming);
    Ok(())
}

pub(super) fn merge_lww_bounded(
    target: &Mutex<LwwMap<String, String>>,
    incoming: LwwMap<String, String>,
    max_entries: usize,
) -> Result<(), NodeError> {
    merge_lww_guard(&mut lock_recover(target), incoming, max_entries)
}

pub(super) fn handle_sync_lww_request(
    enc: &mut EncryptedStream,
    remote_peer: PeerId,
    known: LwwDigest,
    has_more: bool,
    pending: &mut Option<(LwwDigest, usize)>,
    lww_map: &Mutex<LwwMap<String, String>>,
    digests: (&Mutex<PeerDigests>, &Mutex<VecDeque<PeerId>>),
    shutdown: &AtomicBool,
) -> Result<bool, NodeError> {
    if known.is_empty() && has_more {
        return Err(NodeError::Protocol("empty SyncLwwRequest batch".into()));
    }
    let (mut acc, mut bytes) = pending.take().unwrap_or_default();
    bytes += json_byte_len(&known)?;
    if bytes > MAX_CRDT_SYNC_BYTES {
        return Err(NodeError::Protocol("oversized LWW digest payload".into()));
    }
    {
        let map = lock_recover(lww_map);
        for (k, ts) in known {
            if map.get_entry(&k).is_some() {
                acc.entry(k).and_modify(|c| *c = (*c).max(ts)).or_insert(ts);
            }
        }
    }
    if has_more {
        *pending = Some((acc, bytes));
        send_msg(enc, &NodeMessage::Ack)?;
        return Ok(false);
    }
    record_peer_digest(digests.0, digests.1, remote_peer, &acc);
    let delta = lww_delta_against(&lock_recover(lww_map), &acc);
    let batches = split_lww_map_batches(&delta, MAX_SYNC_BATCH_BYTES)?;
    let total = batches.len();
    for (idx, batch) in batches.into_iter().enumerate() {
        if shutdown.load(Ordering::SeqCst) {
            return Ok(true);
        }
        let has_more = idx + 1 < total;
        let resp = NodeMessage::SyncLwwResponse {
            delta: batch,
            has_more,
        };
        send_msg(enc, &resp)?;
        if has_more {
            expect_ack(enc)?;
        }
    }
    Ok(false)
}

pub(super) fn handle_sync_lww_response(
    remote_peer: PeerId,
    delta: LwwMap<String, String>,
    has_more: bool,
    pending: &mut Option<LwwMap<String, String>>,
    resp_bytes: &mut usize,
    lww_map: &Mutex<LwwMap<String, String>>,
    digests: (&Mutex<PeerDigests>, &Mutex<VecDeque<PeerId>>),
) -> Result<(), NodeError> {
    if delta.entries().is_empty() && has_more {
        return Err(NodeError::Protocol("empty SyncLwwResponse batch".into()));
    }
    *resp_bytes = resp_bytes.saturating_add(json_byte_len(&delta)?);
    if *resp_bytes > MAX_CRDT_SYNC_BYTES {
        return Err(NodeError::Protocol("oversized LWW sync payload".into()));
    }
    let mut acc = pending.take().unwrap_or_default();
    merge_lww_guard(&mut acc, delta, MAX_LWW_ENTRIES)?;
    if has_more {
        *pending = Some(acc);
    } else {
        let summary = lww_summary(&acc);
        merge_lww_bounded(lww_map, acc, MAX_LWW_ENTRIES)?;
        record_peer_digest(digests.0, digests.1, remote_peer, &summary);
    }
    Ok(())
}

pub(super) fn handle_sync_or_set_chunk(
    data: &[u8],
    has_more: bool,
    pending: &mut Option<Vec<u8>>,
    or_set: &Mutex<OrSet<String>>,
) -> Result<(), NodeError> {
    if data.is_empty() && has_more {
        return Err(NodeError::Protocol("empty SyncOrSetChunk".into()));
    }
    let mut buf = pending.take().unwrap_or_default();
    if buf.len() + data.len() > MAX_CRDT_SYNC_BYTES {
        return Err(NodeError::Protocol("oversized OrSet sync payload".into()));
    }
    buf.extend_from_slice(data);
    if has_more {
        *pending = Some(buf);
    } else {
        let state: OrSet<String> = serde_json::from_slice(&buf)?;
        merge_or_set_bounded(or_set, state, MAX_ORSET_ENTRIES)?;
    }
    Ok(())
}

pub(super) fn dispatch_sync_message(
    enc: &mut EncryptedStream,
    remote_peer: PeerId,
    msg: NodeMessage,
    pending: &mut SessionPending,
    state: &SessionState,
) -> Result<bool, NodeError> {
    match msg {
        NodeMessage::SyncLwwRequest { known, has_more } => {
            return handle_sync_lww_request(
                enc,
                remote_peer,
                known,
                has_more,
                &mut pending.lww_known,
                &state.lww_map,
                (&state.peer_digests, &state.peer_digest_order),
                &state.shutdown,
            );
        }
        NodeMessage::SyncLwwResponse { delta, has_more } => {
            handle_sync_lww_response(
                remote_peer,
                delta,
                has_more,
                &mut pending.lww_delta,
                &mut pending.lww_resp_bytes,
                &state.lww_map,
                (&state.peer_digests, &state.peer_digest_order),
            )?;
            send_msg(enc, &NodeMessage::Ack)?;
        }
        NodeMessage::SyncLwwDigestRequest => {
            let digest = lww_summary(&lock_recover(&state.lww_map));
            send_lww_digest_batches(enc, &digest, Some(&state.shutdown), |known, has_more| {
                NodeMessage::SyncLwwDigestResponse { known, has_more }
            })?;
        }
        NodeMessage::SyncLwwDigestResponse { .. } => {
            return Err(NodeError::Protocol(
                "unexpected SyncLwwDigestResponse".into(),
            ));
        }
        NodeMessage::SyncOrSetRequest => {
            let snapshot = lock_recover(&state.or_set).clone();
            send_or_set_payload(enc, &snapshot, false, Some(&state.shutdown))?;
        }
        NodeMessage::SyncOrSetResponse { state: incoming } => {
            merge_or_set_bounded(&state.or_set, incoming, MAX_ORSET_ENTRIES)?;
            send_msg(enc, &NodeMessage::Ack)?;
        }
        NodeMessage::SyncOrSetChunk { data, has_more } => {
            handle_sync_or_set_chunk(&data, has_more, &mut pending.or_set, &state.or_set)?;
            send_msg(enc, &NodeMessage::Ack)?;
        }
        _ => {}
    }
    Ok(false)
}

impl MeshNode {
    pub fn sync_lww_with(&self, peer_addr: SocketAddr) -> Result<(), NodeError> {
        let mut enc = self.connect_peer(peer_addr)?;
        let peer = enc.remote_peer();
        let known = lww_summary(&lock_recover(&self.lww_map));
        send_lww_digest_batches(&mut enc, &known, None, |known, has_more| {
            NodeMessage::SyncLwwRequest { known, has_more }
        })?;
        let mut delta = LwwMap::new();
        let mut pulled_bytes = 0usize;
        loop {
            let (batch, has_more) = match recv_msg(&mut enc)? {
                NodeMessage::SyncLwwResponse { delta, has_more } => (delta, has_more),
                _ => return Err(NodeError::Protocol("expected SyncLwwResponse".into())),
            };
            if batch.entries().is_empty() && has_more {
                return Err(NodeError::Protocol("empty SyncLwwResponse batch".into()));
            }
            pulled_bytes = pulled_bytes.saturating_add(json_byte_len(&batch)?);
            if pulled_bytes > MAX_CRDT_SYNC_BYTES {
                return Err(NodeError::Protocol("oversized LWW sync payload".into()));
            }
            merge_lww_guard(&mut delta, batch, MAX_LWW_ENTRIES)?;
            if !has_more {
                break;
            }
            send_msg(&mut enc, &NodeMessage::Ack)?;
        }
        send_msg(&mut enc, &NodeMessage::SyncLwwDigestRequest)?;
        let peer_known = recv_lww_digest(&mut enc, lww_summary(&delta))?;
        let my_delta = {
            let mut guard = lock_recover(&self.lww_map);
            let local_delta = lww_delta_against(&guard, &peer_known);
            merge_lww_guard(&mut guard, delta, MAX_LWW_ENTRIES)?;
            local_delta
        };
        reset_peer_digest(
            &self.peer_lww_digests,
            &self.peer_digest_order,
            peer,
            &peer_known,
        );
        let batches = split_lww_map_batches(&my_delta, MAX_SYNC_BATCH_BYTES)?;
        let total = batches.len();
        for (idx, batch) in batches.into_iter().enumerate() {
            let has_more = idx + 1 < total;
            let pushed_summary = lww_summary(&batch);
            let msg = NodeMessage::SyncLwwResponse {
                delta: batch,
                has_more,
            };
            send_msg(&mut enc, &msg)?;
            expect_ack(&mut enc)?;
            record_peer_digest(
                &self.peer_lww_digests,
                &self.peer_digest_order,
                peer,
                &pushed_summary,
            );
        }
        Ok(())
    }

    /// Synchronizes OrSet state bidirectionally with the peer at `peer_addr`.
    pub fn sync_or_set_with(&self, peer_addr: SocketAddr) -> Result<(), NodeError> {
        let mut enc = self.connect_peer(peer_addr)?;
        send_msg(&mut enc, &NodeMessage::SyncOrSetRequest)?;
        let remote_state = recv_or_set_payload(&mut enc)?;
        validate_or_set(&remote_state, MAX_ORSET_ENTRIES)?;
        let my_state = {
            let mut guard = lock_recover(&self.or_set);
            let local = guard.clone();
            merge_or_set_guard(&mut guard, remote_state, MAX_ORSET_ENTRIES)?;
            local
        };
        send_or_set_payload(&mut enc, &my_state, true, None)
    }
}
