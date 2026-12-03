use ghostmesh_core::crdt::or_set::OrSetError;
use ghostmesh_core::crdt::{HlcTimestamp, LwwMap, OrSet, PNCounter};
use ghostmesh_core::identity::PeerId;
use ghostmesh_core::PNCounter as RootPNCounter;
use serde::de::{
    self, value::SeqDeserializer, Deserialize, DeserializeOwned, IntoDeserializer, Visitor,
};
use serde::Serialize;

#[test]
fn hlc_causality_and_ordering() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let t1 = HlcTimestamp::new(1000, 0, p1);
    let t2 = t1.tick(1000, p1);
    assert_eq!(t2.physical_ms, 1000);
    assert_eq!(t2.logical, 1);
    assert!(t2 > t1);

    let t3 = t2.merge(&HlcTimestamp::new(1050, 0, p2), 1020, p1);
    assert_eq!(t3.physical_ms, 1050);
    assert_eq!(t3.logical, 1);
    assert!(t3 > t2);
}

#[test]
fn lww_map_convergence_and_properties() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let mut map_a = LwwMap::new();
    let mut map_b = LwwMap::new();

    let t1 = HlcTimestamp::new(1000, 0, p1);
    let t2 = HlcTimestamp::new(2000, 0, p2);

    map_a.set("k1".to_string(), "v1_older".to_string(), t1);
    map_b.set("k1".to_string(), "v1_newer".to_string(), t2);

    // Merge A into B and B into A
    let mut a_copy = map_a.clone();
    a_copy.merge(map_b.clone());

    let mut b_copy = map_b.clone();
    b_copy.merge(map_a.clone());

    // Commutativity
    assert_eq!(a_copy, b_copy);
    assert_eq!(a_copy.get(&"k1".to_string()), Some(&"v1_newer".to_string()));

    // Idempotence
    let mut idemp = a_copy.clone();
    idemp.merge(a_copy.clone());
    assert_eq!(idemp, a_copy);

    // Tombstone deletion
    let t3 = HlcTimestamp::new(3000, 0, p1);
    a_copy.delete("k1".to_string(), t3);
    assert_eq!(a_copy.get(&"k1".to_string()), None);
}

#[test]
fn or_set_add_wins_concurrency() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let mut set_a = OrSet::new(p1);
    let mut set_b = OrSet::new(p2);

    set_a.insert("shared_item".to_string());
    set_b.merge(set_a.clone());
    assert!(set_b.contains(&"shared_item".to_string()));

    // Concurrent: B removes item, A re-adds item with new tag
    set_b.remove(&"shared_item".to_string());
    assert!(!set_b.contains(&"shared_item".to_string()));

    set_a.insert("shared_item".to_string());

    // Merge: Add wins over remove because A generated a fresh tag unseen by B's removal
    let mut merged = set_b;
    merged.merge(set_a);
    assert!(merged.contains(&"shared_item".to_string()));
}

#[test]
fn hlc_logical_overflow_carries_to_physical() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let t1 = HlcTimestamp::new(1000, u16::MAX, p1);
    let t2 = t1.tick(1000, p1);
    assert_eq!(t2.physical_ms, 1001);
    assert_eq!(t2.logical, 0);
    assert!(t2 > t1);

    let t_remote = HlcTimestamp::new(1000, u16::MAX, p2);
    let t_merged = t1.merge(&t_remote, 1000, p1);
    assert_eq!(t_merged.physical_ms, 1001);
    assert_eq!(t_merged.logical, 0);
    assert!(t_merged > t1);
    assert!(t_merged > t_remote);
}

#[test]
fn or_set_merge_does_not_adopt_foreign_next_seq() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let mut set_a = OrSet::new(p1);
    let mut set_b = OrSet::new(p2);

    // B inserts with high sequence number
    for _ in 0..10 {
        set_b.insert("b_item".to_string());
    }

    set_a.merge(set_b);
    let tag = set_a.insert("a_item".to_string());
    // set_a should have local sequence 1, not 11
    assert_eq!(tag.peer_id, p1);
    assert_eq!(tag.seq, 1);
}

enum DeVal {
    U64(u64),
    Str(&'static str),
    Seq(Vec<DeVal>),
}

impl<'de> IntoDeserializer<'de, de::value::Error> for DeVal {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> de::Deserializer<'de> for DeVal {
    type Error = de::value::Error;
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            DeVal::U64(v) => visitor.visit_u64(v),
            DeVal::Str(s) => visitor.visit_str(s),
            DeVal::Seq(v) => visitor.visit_seq(SeqDeserializer::new(v.into_iter())),
        }
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}

#[test]
fn or_set_merge_rejects_remote_u64_max_next_seq_poisoning() {
    let mut local = OrSet::new(PeerId([1u8; 32]));
    let peer = |b| DeVal::Seq((0..32).map(|_| DeVal::U64(b)).collect());
    let tag = DeVal::Seq(vec![peer(1), DeVal::U64(u64::MAX)]);
    let raw = DeVal::Seq(vec![
        DeVal::Seq(vec![]),
        DeVal::Seq(vec![tag]),
        DeVal::U64(u64::MAX),
        peer(2),
    ]);
    local.merge(OrSet::deserialize(raw).expect("deserialize OrSet"));
    assert_ne!(local.insert("healthy".to_string()).seq, u64::MAX);
    assert!(local.contains(&"healthy".to_string()));
}

fn de_peer(b: u64) -> DeVal {
    DeVal::Seq((0..32).map(|_| DeVal::U64(b)).collect())
}

fn de_orset(adds: Vec<DeVal>, removals: Vec<DeVal>, next_seq: u64, peer: u64) -> OrSet<String> {
    let raw = DeVal::Seq(vec![
        DeVal::Seq(adds),
        DeVal::Seq(removals),
        DeVal::U64(next_seq),
        de_peer(peer),
    ]);
    OrSet::deserialize(raw).expect("deserialize OrSet")
}

#[test]
fn or_set_self_rehydration_and_near_max_poisoning() {
    let (p1, p2) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let mut origin = OrSet::new(p1);
    origin.insert("keep".to_string());
    origin.insert("gone".to_string());
    let mut remote = OrSet::new(p2);
    remote.merge(origin);
    remote.remove(&"gone".to_string());

    let mut restarted = OrSet::new(p1);
    restarted.merge(remote);
    assert_eq!(restarted.next_seq(), 2);
    assert_eq!(restarted.insert("next".to_string()).seq, 3);

    let add_poison = DeVal::Seq(vec![
        DeVal::Str("poison"),
        DeVal::Seq(vec![de_peer(1), DeVal::U64(u64::MAX)]),
    ]);
    let near_max = DeVal::Seq(vec![de_peer(1), DeVal::U64(u64::MAX - 1)]);
    restarted.merge(de_orset(vec![add_poison], vec![near_max], u64::MAX, 2));
    assert_eq!(restarted.next_seq(), 3);
    assert_eq!(restarted.insert("safe".to_string()).seq, 4);
    restarted.remove(&"poison".to_string());
    assert!(restarted.contains(&"safe".to_string()));

    let mut saturated = de_orset(vec![], vec![], u64::MAX, 1);
    assert_eq!(
        saturated.try_insert("x".into()),
        Err(OrSetError::SequenceExhausted)
    );
}

#[test]
fn or_set_prunes_shadowed_adds_and_compacts_tombstones() {
    let mut set = OrSet::new(PeerId([1u8; 32]));
    set.insert("live".to_string());
    let mut stale = OrSet::new(PeerId([2u8; 32]));
    for _ in 0..25 {
        set.insert("ephemeral".to_string());
        stale.merge(set.clone());
        set.remove(&"ephemeral".to_string());
    }
    assert_eq!(set.record_count(), 1);
    assert_eq!(set.tombstone_count(), 25);

    set.merge(stale);
    assert_eq!(set.record_count(), 1);
    assert!(!set.contains(&"ephemeral".to_string()));

    assert_eq!(set.compact(), 25);
    assert_eq!(set.tombstone_count(), 0);
    assert_eq!(set.record_count(), 1);
    assert_eq!(set.next_seq(), 26);
    assert!(set.contains(&"live".to_string()));
    assert_eq!(set.insert("after".to_string()).seq, 27);
}

#[test]
fn or_set_skips_colliding_tombstone_tags_on_insert() {
    let mut local = OrSet::new(PeerId([1u8; 32]));
    let cap = u64::MAX / 2;
    let t1 = DeVal::Seq(vec![de_peer(1), DeVal::U64(cap)]);
    let t2 = DeVal::Seq(vec![de_peer(1), DeVal::U64(cap + 1)]);
    local.merge(de_orset(vec![], vec![t1, t2], 0, 2));
    assert_eq!(local.insert("ok".to_string()).seq, cap + 2);
    assert!(local.contains(&"ok".to_string()));
}

#[test]
fn pncounter_increment_decrement_and_negative_values() {
    let (p1, p2) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let mut counter = RootPNCounter::new();
    assert_eq!(counter, PNCounter::new());
    assert_eq!(counter.value(), 0);

    counter.increment(p1, 0);
    counter.decrement(p2, 0);
    assert_eq!(counter, PNCounter::new());

    counter.increment(p1, 10);
    counter.decrement(p1, 3);
    assert_eq!(counter.value(), 7);

    counter.decrement(p2, 15);
    assert_eq!(counter.value(), -8);
}

#[test]
fn pncounter_traits_and_canonical_deserialize() {
    fn assert_traits<T: Serialize + DeserializeOwned + Clone + std::fmt::Debug + Eq>() {}
    assert_traits::<PNCounter>();

    let raw = DeVal::Seq(vec![
        DeVal::Seq(vec![
            DeVal::Seq(vec![de_peer(1), DeVal::U64(4)]),
            DeVal::Seq(vec![de_peer(1), DeVal::U64(9)]),
            DeVal::Seq(vec![de_peer(2), DeVal::U64(0)]),
        ]),
        DeVal::Seq(vec![DeVal::Seq(vec![de_peer(2), DeVal::U64(12)])]),
    ]);
    let decoded = PNCounter::deserialize(raw).expect("deserialize PNCounter");
    let mut expected = PNCounter::new();
    expected.increment(PeerId([1u8; 32]), 9);
    expected.decrement(PeerId([2u8; 32]), 12);
    assert_eq!(decoded, expected);
    assert_eq!(decoded.value(), -3);
}

#[test]
fn pncounter_merge_commutativity_associativity_idempotency() {
    let (p1, p2, p3) = (PeerId([1u8; 32]), PeerId([2u8; 32]), PeerId([3u8; 32]));
    let (mut a, mut b, mut c) = (PNCounter::new(), PNCounter::new(), PNCounter::new());
    a.increment(p1, 10);
    b.increment(p1, 4);
    b.decrement(p2, 6);
    c.increment(p3, 3);
    c.decrement(p1, 2);

    let (mut ab, mut ba) = (a.clone(), b.clone());
    ab.merge(&b);
    ba.merge(&a);
    assert_eq!(ab, ba);

    let (mut lhs, mut bc, mut rhs) = (ab.clone(), b.clone(), a.clone());
    lhs.merge(&c);
    bc.merge(&c);
    rhs.merge(&bc);
    assert_eq!(lhs, rhs);
    assert_eq!(lhs.value(), 5);

    let mut idemp = lhs.clone();
    idemp.merge(&lhs);
    assert_eq!(idemp, lhs);
}

#[test]
fn pncounter_saturating_u64_max_bounds() {
    let (p1, p2) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let mut pos = PNCounter::new();
    pos.increment(p1, u64::MAX);
    pos.increment(p1, 1);
    pos.increment(p2, u64::MAX);
    assert_eq!(pos.value(), 2 * i128::from(u64::MAX));

    let mut neg = PNCounter::new();
    neg.decrement(p1, u64::MAX);
    neg.decrement(p1, 5);
    neg.decrement(p2, u64::MAX);
    assert_eq!(neg.value(), -2 * i128::from(u64::MAX));

    pos.merge(&neg);
    assert_eq!(pos.value(), 0);
}

#[test]
fn lww_map_count_metrics_and_selective_compaction() {
    let p1 = PeerId([1u8; 32]);
    let mut map = LwwMap::new();
    assert_eq!(
        (map.entry_count(), map.live_count(), map.tombstone_count()),
        (0, 0, 0)
    );

    map.set("live_old", "v1", HlcTimestamp::new(1000, 0, p1));
    map.set("live_new", "v2", HlcTimestamp::new(3000, 0, p1));
    map.set("dead_old", "v3", HlcTimestamp::new(1200, 0, p1));
    map.delete("dead_old", HlcTimestamp::new(1500, 0, p1));
    map.delete("dead_eq", HlcTimestamp::new(2000, 0, p1));
    map.delete("dead_new", HlcTimestamp::new(2500, 0, p1));

    assert_eq!(
        (map.entry_count(), map.live_count(), map.tombstone_count()),
        (5, 2, 3)
    );

    let cutoff = HlcTimestamp::new(2000, 0, p1);
    assert_eq!(map.compact_tombstones_before(&cutoff), 1);
    assert_eq!(map.compact_tombstones_before(&cutoff), 0);
    assert_eq!(
        (map.entry_count(), map.live_count(), map.tombstone_count()),
        (4, 2, 2)
    );

    assert_eq!(map.get(&"live_old"), Some(&"v1"));
    assert_eq!(map.get(&"live_new"), Some(&"v2"));
    assert!(map.get_entry(&"dead_old").is_none());
    assert!(map.get_entry(&"dead_eq").is_some_and(|e| e.value.is_none()));
    assert!(map
        .get_entry(&"dead_new")
        .is_some_and(|e| e.value.is_none()));

    let future = HlcTimestamp::new(4000, 0, p1);
    assert_eq!(map.compact_tombstones_before(&future), 2);
    assert_eq!(
        (map.entry_count(), map.live_count(), map.tombstone_count()),
        (2, 2, 0)
    );
    assert_eq!(map.compact_tombstones_before(&future), 0);
}

#[test]
fn lww_map_compaction_hlc_boundary_tie_breaking() {
    let (p1, p2, p3) = (PeerId([1u8; 32]), PeerId([2u8; 32]), PeerId([3u8; 32]));
    let mut map = LwwMap::new();

    map.delete("dead_lt_logical", HlcTimestamp::new(2000, 4, p3));
    map.delete("dead_lt_peer", HlcTimestamp::new(2000, 5, p1));
    map.delete("dead_eq", HlcTimestamp::new(2000, 5, p2));
    map.delete("dead_gt_peer", HlcTimestamp::new(2000, 5, p3));
    map.set("live_lt_peer", "alive", HlcTimestamp::new(2000, 5, p1));

    let cutoff = HlcTimestamp::new(2000, 5, p2);
    assert_eq!(map.compact_tombstones_before(&cutoff), 2);
    assert_eq!(
        (map.entry_count(), map.live_count(), map.tombstone_count()),
        (3, 1, 2)
    );
    assert!(map.get_entry(&"dead_lt_logical").is_none());
    assert!(map.get_entry(&"dead_lt_peer").is_none());
    assert!(map.get_entry(&"dead_eq").is_some_and(|e| e.value.is_none()));
    assert!(map
        .get_entry(&"dead_gt_peer")
        .is_some_and(|e| e.value.is_none()));
    assert_eq!(map.get(&"live_lt_peer"), Some(&"alive"));
}

#[test]
fn lww_map_compaction_merge_and_tombstone_dominance() {
    let (p1, p2) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let mut a = LwwMap::new();
    a.set("keep", "v1", HlcTimestamp::new(1000, 0, p1));
    a.set("old_gone", "v2", HlcTimestamp::new(1000, 1, p1));
    a.delete("old_gone", HlcTimestamp::new(1500, 0, p1));
    a.delete("recent_gone", HlcTimestamp::new(2500, 0, p2));

    let mut b = a.clone();
    let cutoff = HlcTimestamp::new(2000, 0, p1);
    assert_eq!(a.compact_tombstones_before(&cutoff), 1);
    assert_eq!(b.compact_tombstones_before(&cutoff), 1);

    let (mut ab, mut ba) = (a.clone(), b.clone());
    ab.merge(b);
    ba.merge(a);
    assert_eq!(ab, ba);
    let mut idemp = ab.clone();
    idemp.merge(ab.clone());
    assert_eq!(idemp, ab);
    assert_eq!(
        (ab.entry_count(), ab.live_count(), ab.tombstone_count()),
        (2, 1, 1)
    );

    let mut stale = LwwMap::new();
    stale.set("recent_gone", "stale", HlcTimestamp::new(2000, 0, p2));
    stale.set("old_gone", "reborn", HlcTimestamp::new(1200, 0, p2));
    ab.merge(stale);

    assert_eq!(ab.get(&"recent_gone"), None);
    assert_eq!(ab.get(&"old_gone"), Some(&"reborn"));
    ab.set("old_gone", "fresh", HlcTimestamp::new(3000, 0, p1));
    assert_eq!(ab.get(&"old_gone"), Some(&"fresh"));
    assert_eq!(
        (ab.entry_count(), ab.live_count(), ab.tombstone_count()),
        (3, 2, 1)
    );
}

#[test]
fn hlc_checked_tick_advances_logical_rolls_physical_and_errors_on_overflow() {
    use ghostmesh_core::crdt::hlc::HlcError;

    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let base = HlcTimestamp::new(100, 0, p1);
    let advanced = base.checked_tick(150, p2).expect("physical advance");
    assert_eq!(advanced, HlcTimestamp::new(150, 0, p2));

    let same_phys = advanced.checked_tick(150, p2).expect("logical advance");
    assert_eq!(same_phys, HlcTimestamp::new(150, 1, p2));

    let rolled = HlcTimestamp::new(150, u16::MAX, p1)
        .checked_tick(150, p2)
        .expect("logical rollover");
    assert_eq!(rolled, HlcTimestamp::new(151, 0, p2));

    let saturated = HlcTimestamp::new(u64::MAX, u16::MAX, p1);
    assert_eq!(saturated.checked_tick(u64::MAX, p2), Err(HlcError::Overflow));
}

#[test]
fn hlc_ord_breaks_ties_by_logical_then_peer_id() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let t_phys = HlcTimestamp::new(100, 5, p1);
    let t_phys_hi = HlcTimestamp::new(101, 0, p1);
    let t_log_hi = HlcTimestamp::new(100, 6, p1);
    let t_peer_hi = HlcTimestamp::new(100, 5, p2);

    assert!(t_phys < t_phys_hi);
    assert!(t_phys < t_log_hi);
    assert!(t_phys < t_peer_hi);
    assert!(t_log_hi > t_peer_hi);
}

#[test]
fn hlc_checked_merge_covers_all_physical_branches_and_overflow() {
    use ghostmesh_core::crdt::hlc::HlcError;

    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let local = HlcTimestamp::new(200, 4, p1);
    let remote = HlcTimestamp::new(200, 7, p2);
    assert_eq!(
        local.checked_merge(&remote, 150, p1).expect("equal max phys"),
        HlcTimestamp::new(200, 8, p1)
    );

    let ahead_local = HlcTimestamp::new(300, 5, p1);
    assert_eq!(
        ahead_local.checked_merge(&remote, 150, p1).expect("local max phys"),
        HlcTimestamp::new(300, 6, p1)
    );

    let ahead_remote = HlcTimestamp::new(400, 9, p2);
    assert_eq!(
        local.checked_merge(&ahead_remote, 150, p1).expect("remote max phys"),
        HlcTimestamp::new(400, 10, p1)
    );

    assert_eq!(
        local.checked_merge(&remote, 500, p1).expect("wall clock ahead"),
        HlcTimestamp::new(500, 0, p1)
    );

    let sat = HlcTimestamp::new(u64::MAX, u16::MAX, p2);
    assert_eq!(local.checked_merge(&sat, 0, p1), Err(HlcError::Overflow));
}

#[test]
fn pn_counter_merge_is_idempotent_and_commutative() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);
    let mut a = PNCounter::new();
    a.increment(p1, 5);
    a.decrement(p1, 2);

    let mut b = PNCounter::new();
    b.increment(p2, 10);
    b.decrement(p2, 4);

    let mut ab = a.clone();
    ab.merge(&b);
    let mut ba = b.clone();
    ba.merge(&a);
    assert_eq!(ab.value(), 9);
    assert_eq!(ab.value(), ba.value());

    ab.merge(&b);
    assert_eq!(ab.value(), 9);
}

#[test]
fn lww_map_merge_is_idempotent_and_breaks_ties_deterministically() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);
    let ts_a = HlcTimestamp::new(100, 0, p1);
    let ts_b = HlcTimestamp::new(100, 0, p2);

    let mut map_a = LwwMap::new();
    map_a.set("k".to_string(), "from_p1".to_string(), ts_a);

    let mut map_b = LwwMap::new();
    map_b.set("k".to_string(), "from_p2".to_string(), ts_b);

    let mut ab = map_a.clone();
    ab.merge(map_b.clone());
    let mut ba = map_b.clone();
    ba.merge(map_a);

    assert_eq!(ab.get(&"k".to_string()), ba.get(&"k".to_string()));
    ab.merge(map_b);
    assert_eq!(ab.get(&"k".to_string()), ba.get(&"k".to_string()));
}

#[test]
fn or_set_merge_is_idempotent_and_commutative() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);
    let mut set_a = OrSet::new(p1);
    set_a.insert("alpha".to_string());
    set_a.insert("shared".to_string());

    let mut set_b = OrSet::new(p2);
    set_b.insert("beta".to_string());
    set_b.merge(set_a.clone());
    set_b.remove(&"shared".to_string());

    let mut ab = set_a.clone();
    ab.merge(set_b.clone());
    let mut ba = set_b.clone();
    ba.merge(set_a);

    assert_eq!(ab.contains(&"alpha".to_string()), ba.contains(&"alpha".to_string()));
    assert_eq!(ab.contains(&"beta".to_string()), ba.contains(&"beta".to_string()));
    assert!(!ab.contains(&"shared".to_string()));
    assert!(!ba.contains(&"shared".to_string()));

    ab.merge(set_b);
    assert_eq!(ab.record_count(), ba.record_count());
}

#[test]
fn hlc_tick_advances_on_newer_wall_clock_and_orders_by_peer() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let t1 = HlcTimestamp::new(1000, 5, p1);
    let t2 = t1.tick(1025, p1);
    assert_eq!(t2.physical_ms, 1025);
    assert_eq!(t2.logical, 0);
    assert!(t2 > t1);

    let same_a = HlcTimestamp::new(1025, 0, p1);
    let same_b = HlcTimestamp::new(1025, 0, p2);
    assert!(same_a < same_b);
}

#[test]
fn hlc_merge_preserves_local_when_ahead_and_advances_equal_physical() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);

    let local_ahead = HlcTimestamp::new(2000, 3, p1);
    let remote_behind = HlcTimestamp::new(1900, 9, p2);
    let merged = local_ahead.merge(&remote_behind, 1950, p1);
    assert_eq!(merged.physical_ms, 2000);
    assert_eq!(merged.logical, 4);

    let remote_equal = HlcTimestamp::new(2000, 7, p2);
    let merged_eq = local_ahead.merge(&remote_equal, 1950, p1);
    assert_eq!(merged_eq.physical_ms, 2000);
    assert_eq!(merged_eq.logical, 8);
}

#[test]
fn pncounter_multi_peer_merge_with_empty_counter() {
    let (p1, p2) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let mut counter = PNCounter::new();
    counter.increment(p1, 12);
    counter.decrement(p2, 5);

    let empty = PNCounter::new();
    counter.merge(&empty);
    assert_eq!(counter.value(), 7);

    let mut target = PNCounter::new();
    target.merge(&counter);
    assert_eq!(target.value(), 7);
}

#[test]
fn pncounter_default_matches_new_and_preserves_negative_state() {
    let (p1, p2) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let mut counter = PNCounter::default();
    assert_eq!(counter, PNCounter::new());
    counter.increment(p1, 4);
    counter.decrement(p2, 19);

    let cloned = counter.clone();
    assert_eq!(cloned, counter);
    assert_eq!(cloned.value(), -15);
}

#[test]
fn lww_map_equal_physical_logical_breaks_tie_by_peer_id() {
    let (p1, p2) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let mut map_a = LwwMap::new();
    let mut map_b = LwwMap::new();

    map_a.set("k", "from_p1", HlcTimestamp::new(5000, 1, p1));
    map_b.set("k", "from_p2", HlcTimestamp::new(5000, 1, p2));

    map_a.merge(map_b);
    assert_eq!(map_a.get(&"k"), Some(&"from_p2"));
}

#[test]
fn lww_map_tombstone_resurrection_with_newer_hlc() {
    let p1 = PeerId([1u8; 32]);
    let mut map = LwwMap::new();

    map.set("k", "v1", HlcTimestamp::new(1000, 0, p1));
    map.delete("k", HlcTimestamp::new(2000, 0, p1));
    assert_eq!(map.get(&"k"), None);

    map.set("k", "v2", HlcTimestamp::new(3000, 0, p1));
    assert_eq!(map.get(&"k"), Some(&"v2"));
    assert_eq!(map.live_count(), 1);
    assert_eq!(map.tombstone_count(), 0);
}

#[test]
fn or_set_remove_then_readd_preserves_item() {
    let p1 = PeerId([1u8; 32]);
    let mut set = OrSet::new(p1);

    let t1 = set.insert("item".to_string());
    set.remove(&"item".to_string());
    assert!(!set.contains(&"item".to_string()));

    let t2 = set.insert("item".to_string());
    assert!(t2.seq > t1.seq);
    assert!(set.contains(&"item".to_string()));
    assert_eq!(set.record_count(), 1);
}

#[test]
fn or_set_empty_merge_and_compact_idempotence() {
    let (p1, p2) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let mut set = OrSet::new(p1);
    set.insert("alpha".to_string());
    set.merge(OrSet::new(p2));

    assert!(set.contains(&"alpha".to_string()));
    assert_eq!(set.compact(), 0);
    assert_eq!(set.compact(), 0);
    assert_eq!(set.record_count(), 1);
}

#[test]
fn hlc_tick_advances_logical_when_wall_clock_stalls() {
    let p1 = PeerId([1u8; 32]);
    let mut clock = Hlc::new(p1);
    let t1 = clock.tick(1_000);
    let t2 = clock.tick(1_000);
    let t3 = clock.tick(900);

    assert_eq!(t1.wall_ms, 1_000);
    assert_eq!(t2.wall_ms, 1_000);
    assert_eq!(t2.logical, t1.logical + 1);
    assert_eq!(t3.wall_ms, 1_000);
    assert_eq!(t3.logical, t2.logical + 1);
}

#[test]
fn hlc_receive_advances_past_remote_future_timestamp() {
    let p1 = PeerId([1u8; 32]);
    let p2 = PeerId([2u8; 32]);
    let mut local = Hlc::new(p1);
    let mut remote = Hlc::new(p2);

    let remote_ts = remote.tick(5_000);
    let merged = local.receive(1_000, remote_ts);

    assert_eq!(merged.wall_ms, 5_000);
    assert!(merged.logical > remote_ts.logical);
}

#[test]
fn lww_map_merge_is_idempotent_for_identical_state() {
    let p1 = PeerId([1u8; 32]);
    let mut map = LwwMap::new(p1);
    map.insert("k1".to_string(), b"v1".to_vec(), 100);
    map.insert("k2".to_string(), b"v2".to_vec(), 200);

    let snapshot = map.clone();
    map.merge(snapshot);

    assert_eq!(map.get(&"k1".to_string()), Some(&b"v1".to_vec()));
    assert_eq!(map.get(&"k2".to_string()), Some(&b"v2".to_vec()));
    assert_eq!(map.len(), 2);
}

#[test]
fn or_set_concurrent_insert_and_remove_across_peers_add_wins() {
    let (p1, p2) = (PeerId([1u8; 32]), PeerId([2u8; 32]));
    let mut s1 = OrSet::new(p1);
    let mut s2 = OrSet::new(p2);

    s1.insert("shared".to_string());
    s2.merge(s1.clone());

    s1.remove(&"shared".to_string());
    s2.insert("shared".to_string());

    s1.merge(s2.clone());
    s2.merge(s1.clone());

    assert!(s1.contains(&"shared".to_string()));
    assert!(s2.contains(&"shared".to_string()));
}

