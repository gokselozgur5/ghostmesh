//! Peer accept loop, worker spawning, and encrypted session handling.

use super::lock_recover;
use std::collections::HashMap;
use std::io;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

pub(super) type WorkerEntry = (Option<TcpStream>, JoinHandle<()>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AcceptErrorAction {
    Continue,
    Backoff,
    Break,
}

pub(super) fn classify_accept_error(err: &io::Error) -> AcceptErrorAction {
    match err.kind() {
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::TimedOut => AcceptErrorAction::Continue,
        io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory | io::ErrorKind::ResourceBusy => {
            AcceptErrorAction::Backoff
        }
        _ if cfg!(unix) && matches!(err.raw_os_error(), Some(23 | 24)) => {
            AcceptErrorAction::Backoff
        }
        _ => AcceptErrorAction::Break,
    }
}

pub(super) struct WorkerGuard {
    pub(super) id: u64,
    pub(super) slots: Arc<AtomicUsize>,
    pub(super) done: Arc<AtomicBool>,
    pub(super) workers: Arc<Mutex<HashMap<u64, WorkerEntry>>>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.slots.fetch_sub(1, Ordering::SeqCst);
        self.done.store(true, Ordering::SeqCst);
        lock_recover(&self.workers).remove(&self.id);
    }
}
