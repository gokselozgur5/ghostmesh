//! Core primitives for ghostmesh: cryptographic identity, E2EE framing, CRDTs, and transfer.

pub mod announcement;
pub mod crdt;
pub mod crypto;
pub mod identity;
pub mod sync;
pub mod transfer;

pub use announcement::{AnnouncementError, PeerAnnouncement};
pub use crdt::{HlcTimestamp, LwwEntry, LwwMap, OrSet, PNCounter};
pub use crypto::{CryptoError, KeyExchange, SessionCipher, SessionKey};
pub use identity::{IdentityError, PeerId, PeerIdentity};
pub use sync::{scan_directory, SyncError, SyncState};
pub use transfer::{ChunkInfo, ChunkManifest, TransferError, TransferState, DEFAULT_CHUNK_SIZE};
