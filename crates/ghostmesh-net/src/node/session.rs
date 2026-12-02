//! Peer accept loop, worker spawning, and encrypted session handling.

use std::io;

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
