use crate::identity::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

const MAX_REHYDRATED_SEQ: u64 = u64::MAX / 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum OrSetError {
    #[error("or-set sequence counter exhausted")]
    SequenceExhausted,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Tag {
    pub peer_id: PeerId,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ElementRecord<T: Ord + Clone> {
    pub element: T,
    pub tag: Tag,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrSet<T: Ord + Clone> {
    adds: BTreeSet<ElementRecord<T>>,
    removals: BTreeSet<Tag>,
    next_seq: u64,
    peer_id: PeerId,
}

impl<T: Ord + Clone> OrSet<T> {
    pub fn new(peer_id: PeerId) -> Self {
        Self {
            adds: BTreeSet::new(),
            removals: BTreeSet::new(),
            next_seq: 0,
            peer_id,
        }
    }

    pub fn try_insert(&mut self, element: T) -> Result<Tag, OrSetError> {
        let mut seq = self.next_seq;
        loop {
            seq = seq.checked_add(1).ok_or(OrSetError::SequenceExhausted)?;
            let tag = Tag {
                peer_id: self.peer_id,
                seq,
            };
            let collides = self.removals.contains(&tag)
                || (seq > MAX_REHYDRATED_SEQ && self.adds.iter().any(|r| r.tag == tag));
            if !collides {
                self.next_seq = seq;
                self.adds.insert(ElementRecord {
                    element,
                    tag: tag.clone(),
                });
                return Ok(tag);
            }
        }
    }

    pub fn insert(&mut self, element: T) -> Tag {
        self.try_insert(element)
            .expect("OrSet local sequence counter exhausted")
    }

    pub fn remove(&mut self, element: &T) {
        for record in &self.adds {
            if &record.element == element {
                self.removals.insert(record.tag.clone());
            }
        }
        self.prune_shadowed_adds();
    }

    pub fn contains(&self, element: &T) -> bool {
        self.adds
            .iter()
            .any(|r| &r.element == element && !self.removals.contains(&r.tag))
    }

    pub fn elements(&self) -> BTreeSet<T> {
        self.adds
            .iter()
            .filter(|r| !self.removals.contains(&r.tag))
            .map(|r| r.element.clone())
            .collect()
    }

    pub fn record_count(&self) -> usize {
        self.adds.len()
    }

    pub fn tombstone_count(&self) -> usize {
        self.removals.len()
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    fn prune_shadowed_adds(&mut self) -> usize {
        let before = self.adds.len();
        self.adds.retain(|r| !self.removals.contains(&r.tag));
        before - self.adds.len()
    }

    /// Prunes shadowed add records and clears accumulated removal tombstones.
    ///
    /// Only safe after causal stability across peers; clearing tombstones while a
    /// remote replica still holds the removed record allows re-introduction on merge.
    pub fn compact(&mut self) -> usize {
        let pruned_adds = self.prune_shadowed_adds();
        let pruned_tombstones = self.removals.len();
        self.removals.clear();
        pruned_adds + pruned_tombstones
    }

    fn adopt_remote_seq(&mut self, tag: &Tag) {
        if tag.peer_id == self.peer_id && tag.seq <= MAX_REHYDRATED_SEQ && tag.seq > self.next_seq {
            self.next_seq = tag.seq;
        }
    }

    pub fn merge(&mut self, other: Self) {
        for record in &other.adds {
            self.adopt_remote_seq(&record.tag);
        }
        for tag in &other.removals {
            self.adopt_remote_seq(tag);
        }
        self.adds.extend(other.adds);
        self.removals.extend(other.removals);
        self.prune_shadowed_adds();
    }
}
