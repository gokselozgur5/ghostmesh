use ghostmesh_net::node::MeshNode;
use std::collections::{BTreeSet, HashMap};

pub const MAX_MONITOR_NODES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeStatus {
    Online,
    Syncing,
    Offline,
}

impl NodeStatus {
    pub fn badge(&self) -> (&'static str, &'static str) {
        match self {
            NodeStatus::Online => ("● ONLINE", "\x1B[92m"),
            NodeStatus::Syncing => ("◐ SYNC", "\x1B[93m"),
            NodeStatus::Offline => ("○ OFFLINE", "\x1B[90m"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MonitorNode {
    pub id: String,
    pub name: String,
    pub addr: String,
    pub status: NodeStatus,
    pub crdt_version: u64,
    pub active_links: usize,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub file_name: String,
    pub total_chunks: usize,
    pub completed_chunks: usize,
    pub total_bytes: u64,
    pub root_hash_prefix: String,
}

impl TransferProgress {
    pub fn percent(&self) -> u8 {
        if self.total_chunks == 0 {
            100
        } else {
            ((self.completed_chunks as f32 / self.total_chunks as f32) * 100.0) as u8
        }
    }
}

#[derive(Debug, Clone)]
pub struct MonitorState {
    pub tick: u64,
    pub nodes: Vec<MonitorNode>,
    pub matrix: Vec<Vec<Option<u32>>>,
    pub transfers: Vec<TransferProgress>,
    pub events: Vec<String>,
}

fn hash_prefix(root_hash: [u8; 32]) -> String {
    blake3::Hash::from(root_hash).to_hex()[..8].into()
}

fn snapshot_active_transfers(node: &MeshNode) -> Vec<TransferProgress> {
    node.active_transfer_snapshots()
        .into_iter()
        .map(|meta| TransferProgress {
            file_name: meta.file_name,
            total_chunks: meta.total_chunks,
            completed_chunks: meta.completed_chunks,
            total_bytes: meta.total_bytes,
            root_hash_prefix: hash_prefix(meta.root_hash),
        })
        .collect()
}

impl MonitorState {
    pub fn new() -> Self {
        Self {
            tick: 0,
            nodes: Vec::new(),
            matrix: Vec::new(),
            transfers: Vec::new(),
            events: Vec::new(),
        }
    }

    pub fn add_event(&mut self, ev: String) {
        if self.events.len() >= 8 {
            self.events.remove(0);
        }
        self.events.push(ev);
    }

    pub fn from_live_node(node: &MeshNode, tick: u64, uptime_secs: u64) -> Self {
        let mut s = Self {
            tick,
            ..Self::new()
        };
        let peer_hex = node.peer_id().to_hex();
        let short = peer_hex.get(..4).unwrap_or(&peer_hex);
        let addr = node.local_addr();
        let crdt = node.lww_snapshot().entries().len() as u64;
        let or_elems = node.or_set_snapshot().elements();
        let rtts: HashMap<String, u32> = node
            .peer_rtt_snapshots()
            .into_iter()
            .map(|(p, ms)| (p.to_hex(), ms.min(u32::MAX as u64) as u32))
            .collect();
        let mut peers: BTreeSet<String> = or_elems.iter().cloned().collect();
        peers.extend(rtts.keys().cloned());
        peers.remove(&peer_hex);
        let total_peers = peers.len();
        let max_remote = MAX_MONITOR_NODES.saturating_sub(1);
        let mut visible: Vec<String> = rtts
            .keys()
            .filter(|p| *p != &peer_hex)
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(max_remote)
            .collect();
        if visible.len() < max_remote {
            visible.extend(
                peers
                    .into_iter()
                    .filter(|p| !rtts.contains_key(p))
                    .take(max_remote - visible.len()),
            );
        }
        let active_conns = node.active_peers();
        let active_xfers = snapshot_active_transfers(node);
        let completed = node.completed_snapshots();
        let done = completed.len();
        let has_active_xfer = !active_xfers.is_empty();
        let mk = |id, name, a, status, links| MonitorNode {
            id,
            name,
            addr: a,
            status,
            crdt_version: crdt,
            active_links: links,
        };
        let status = if has_active_xfer {
            NodeStatus::Syncing
        } else {
            NodeStatus::Online
        };
        s.nodes.push(mk(
            peer_hex.clone(),
            format!("LOCAL-{short}"),
            addr.to_string(),
            status,
            total_peers.max(active_conns),
        ));
        for p in &visible {
            let label = if rtts.contains_key(p) {
                "probed"
            } else {
                "discovered"
            };
            s.nodes.push(mk(
                p.clone(),
                format!("PEER-{}", p.get(..4).unwrap_or(p)),
                label.into(),
                NodeStatus::Online,
                1,
            ));
        }
        s.matrix = vec![vec![None; s.nodes.len()]; s.nodes.len()];
        for i in 1..s.nodes.len() {
            if let Some(&ms) = rtts.get(&s.nodes[i].id) {
                s.matrix[0][i] = Some(ms);
                s.matrix[i][0] = Some(ms);
            }
        }
        s.transfers.extend(active_xfers);
        for meta in completed {
            let chunks = meta.chunk_count as usize;
            s.transfers.push(TransferProgress {
                file_name: meta.file_name,
                total_chunks: chunks,
                completed_chunks: chunks,
                total_bytes: meta.total_bytes,
                root_hash_prefix: hash_prefix(meta.root_hash),
            });
        }
        s.add_event(format!(
            "[LIVE] {short} @ {addr} | up {uptime_secs}s | crdt:{crdt} | orset:{} | active:{active_conns} | rtts:{} | files:{done}",
            or_elems.len(),
            rtts.len()
        ));
        s
    }
}

impl Default for MonitorState {
    fn default() -> Self {
        Self::new()
    }
}

pub fn mock_initial_state() -> MonitorState {
    let mut state = MonitorState::new();
    state.nodes = vec![
        MonitorNode {
            id: "node-alpha".into(),
            name: "ALPHA-01".into(),
            addr: "127.0.0.1:9001".into(),
            status: NodeStatus::Online,
            crdt_version: 142,
            active_links: 3,
        },
        MonitorNode {
            id: "node-bravo".into(),
            name: "BRAVO-02".into(),
            addr: "127.0.0.1:9002".into(),
            status: NodeStatus::Online,
            crdt_version: 142,
            active_links: 3,
        },
        MonitorNode {
            id: "node-charlie".into(),
            name: "CHARLIE-03".into(),
            addr: "127.0.0.1:9003".into(),
            status: NodeStatus::Syncing,
            crdt_version: 139,
            active_links: 2,
        },
    ];
    state.matrix = vec![
        vec![None, Some(4), Some(12)],
        vec![Some(4), None, Some(8)],
        vec![Some(12), Some(8), None],
    ];
    state.transfers = vec![TransferProgress {
        file_name: "payload.bin".into(),
        total_chunks: 32,
        completed_chunks: 14,
        total_bytes: 2097152,
        root_hash_prefix: "e3b0c442".into(),
    }];
    state.add_event("[INIT] Mesh monitor online. 3 nodes verified via BLAKE3".into());
    state
}

pub fn advance_simulation(state: &mut MonitorState) {
    state.tick += 1;
    let mut completed_event = None;
    for t in &mut state.transfers {
        if t.completed_chunks < t.total_chunks {
            t.completed_chunks += 1;
            if t.completed_chunks == t.total_chunks {
                completed_event = Some(format!(
                    "[CHUNK] File {} assembly complete (root: {})",
                    t.file_name, t.root_hash_prefix
                ));
            }
        }
    }
    if let Some(ev) = completed_event {
        state.add_event(ev);
    }
    if state.tick.is_multiple_of(5) {
        if let Some(r) = state.matrix.get_mut(0).and_then(|row| row.get_mut(1)) {
            *r = Some(3 + ((state.tick % 4) as u32));
        }
    }
    if state.tick == 18 {
        if let Some(c) = state.nodes.get_mut(2) {
            c.status = NodeStatus::Online;
            c.crdt_version = 142;
            c.active_links = 3;
            state.add_event("[SYNC] CHARLIE-03 reached CRDT LWW convergence".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::render::render_frame;
    use ghostmesh_core::identity::PeerIdentity;
    use ghostmesh_core::transfer::{ChunkManifest, TransferState};
    use ghostmesh_net::handshake::{client_handshake, EncryptedStream};
    use ghostmesh_net::node::NodeMessage;
    use rand_core::OsRng;
    use std::net::{SocketAddr, TcpStream};

    fn open_partial_transfer(
        addr: SocketAddr,
        man: ChunkManifest,
        first: Option<&[u8]>,
    ) -> EncryptedStream {
        let mut rng = OsRng;
        let id = PeerIdentity::generate(&mut rng);
        let mut enc = client_handshake(TcpStream::connect(addr).unwrap(), &id, &mut rng).unwrap();
        let name = man.file_name.clone();
        let send = |s: &mut EncryptedStream, msg: &NodeMessage| {
            s.send_encrypted(&serde_json::to_vec(msg).unwrap()).unwrap();
            let _ = s.recv_encrypted().unwrap();
        };
        send(&mut enc, &NodeMessage::SendFileManifest { manifest: man });
        if let Some(chunk) = first {
            send(
                &mut enc,
                &NodeMessage::SendFileChunk {
                    file_name: name,
                    chunk_index: 0,
                    data: chunk.to_vec(),
                },
            );
        }
        enc
    }

    #[test]
    fn from_live_node_feeds_rtts_and_orset() {
        let mut rng = OsRng;
        let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        let rtt = node_a.ping_peer(node_b.local_addr()).unwrap() as u32;
        let disc = "f".repeat(64);
        node_a.insert_or_set(disc.clone()).unwrap();

        let st = MonitorState::from_live_node(&node_a, 7, 12);
        let b_idx = st
            .nodes
            .iter()
            .position(|n| n.id == node_b.peer_id().to_hex())
            .unwrap();
        let d_idx = st.nodes.iter().position(|n| n.id == disc).unwrap();
        assert_eq!(st.nodes.len(), 3);
        assert_eq!(st.nodes[0].status, NodeStatus::Online);
        assert_eq!(st.nodes[0].active_links, 2);
        assert_eq!(st.matrix[0][b_idx], Some(rtt));
        assert_eq!(st.matrix[b_idx][0], Some(rtt));
        assert_eq!(st.matrix[0][d_idx], None);
        assert!(st.events[0].contains("orset:1") && st.events[0].contains("rtts:1"));
    }

    #[test]
    fn from_live_node_feeds_transfer_bars() {
        let mut rng = OsRng;
        let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        node_b
            .send_file_to(node_a.local_addr(), "done.bin", &[7u8; 1024])
            .unwrap();
        let raw = vec![3u8; 80 * 1024];
        let manifest = ChunkManifest::build("part.bin".into(), &raw, 64 * 1024).unwrap();
        let _part = open_partial_transfer(node_a.local_addr(), manifest, Some(&raw[..64 * 1024]));

        let st = MonitorState::from_live_node(&node_a, 3, 5);
        assert_eq!(st.nodes[0].status, NodeStatus::Syncing);
        assert_eq!(st.transfers.len(), 2);
        assert_eq!(st.transfers[0].file_name, "part.bin");
        assert_eq!(st.transfers[0].percent(), 50);
        assert_eq!(st.transfers[1].file_name, "done.bin");
        assert_eq!(st.transfers[1].percent(), 100);
        let frame = render_frame(&st, 100);
        assert!(frame.contains("part.bin") && frame.contains("done.bin"));
    }

    #[test]
    fn repro_from_live_node_bounds_matrix_size() {
        let mut rng = OsRng;
        let node = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        for i in 0..80 {
            node.insert_or_set(format!("peer_{i:03}")).unwrap();
        }
        let st = MonitorState::from_live_node(&node, 1, 10);
        assert!(st.nodes.len() <= 64);
        assert!(st.matrix.len() <= 64 && st.matrix.iter().all(|r| r.len() <= 64));
    }

    #[test]
    fn from_live_node_prioritizes_probed_peers_within_cap() {
        let mut rng = OsRng;
        let node = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        let peer = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        let rtt = node.ping_peer(peer.local_addr()).unwrap() as u32;
        for i in 0..80 {
            node.insert_or_set(format!("0000_{i:03}")).unwrap();
        }
        let st = MonitorState::from_live_node(&node, 2, 10);
        let idx = st
            .nodes
            .iter()
            .position(|n| n.id == peer.peer_id().to_hex())
            .unwrap();
        assert_eq!(st.nodes.len(), MAX_MONITOR_NODES);
        assert_eq!(st.matrix.len(), MAX_MONITOR_NODES);
        assert_eq!(st.nodes[0].active_links, 81);
        assert_eq!(st.matrix[0][idx], Some(rtt));
    }

    #[test]
    fn repro_from_live_node_root_hash_matches_manifest() {
        let mut rng = OsRng;
        let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        let peer_c = PeerIdentity::generate(&mut rng).peer_id();
        let raw = vec![0xABu8; 80 * 1024];
        let manifest = ChunkManifest::build("payload.bin".into(), &raw, 64 * 1024).unwrap();
        let expected_prefix = blake3::Hash::from(manifest.root_hash).to_hex()[..8].to_string();

        let key = (peer_c, "payload.bin".into());
        node_a
            .transfer_states
            .lock()
            .unwrap()
            .insert(key.clone(), TransferState::new(manifest).unwrap());
        let st_active = MonitorState::from_live_node(&node_a, 1, 1);
        assert_eq!(st_active.transfers[0].root_hash_prefix, expected_prefix);
        node_a.transfer_states.lock().unwrap().remove(&key);

        node_b
            .send_file_to(node_a.local_addr(), "payload.bin", &raw)
            .unwrap();
        let st_done = MonitorState::from_live_node(&node_a, 2, 2);
        assert_eq!(st_done.transfers.len(), 1);
        assert_eq!(st_done.transfers[0].root_hash_prefix, expected_prefix);
    }

    #[test]
    fn from_live_node_preserves_same_name_and_zero_byte_meta() {
        let mut rng = OsRng;
        let node_a = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        let node_b = MeshNode::bind(PeerIdentity::generate(&mut rng), "127.0.0.1:0").unwrap();
        let peer_c = PeerIdentity::generate(&mut rng).peer_id();
        let raw = vec![0xCDu8; 80 * 1024];
        let man = ChunkManifest::build("shared.bin".into(), &raw, 64 * 1024).unwrap();
        let zero = ChunkManifest::build("empty.bin".into(), &[], 64 * 1024).unwrap();

        node_b
            .send_file_to(node_a.local_addr(), "shared.bin", &raw)
            .unwrap();
        node_b
            .send_file_to(node_a.local_addr(), "empty.bin", &[])
            .unwrap();
        node_a.transfer_states.lock().unwrap().insert(
            (peer_c, "shared.bin".into()),
            TransferState::new(man).unwrap(),
        );

        let st = MonitorState::from_live_node(&node_a, 3, 3);
        assert_eq!(st.nodes[0].status, NodeStatus::Syncing);
        assert_eq!(st.transfers.len(), 3);
        assert_eq!(st.transfers[0].file_name, "shared.bin");
        assert_eq!(st.transfers[1].file_name, "empty.bin");
        assert_eq!(st.transfers[1].total_chunks, 0);
        assert_eq!(st.transfers[1].percent(), 100);
        assert_eq!(
            st.transfers[1].root_hash_prefix,
            hash_prefix(zero.root_hash)
        );
        assert_eq!(st.transfers[2].file_name, "shared.bin");
        assert!(st.events[0].contains("files:2"));
    }
}
