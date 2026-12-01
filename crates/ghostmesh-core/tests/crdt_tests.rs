use ghostmesh_core::crdt::{HlcTimestamp, LwwMap, OrSet};
use ghostmesh_core::identity::PeerId;
use serde::de::{self, value::SeqDeserializer, Deserialize, IntoDeserializer, Visitor};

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
