use ghostmesh_net::wire::*;
use std::io::{Cursor, ErrorKind};

#[test]
fn test_message_kind_roundtrip() {
    let kinds = [
        MessageKind::HandshakeHello,
        MessageKind::CrdtDelta,
        MessageKind::FileManifest,
        MessageKind::FileChunk,
        MessageKind::Ping,
        MessageKind::Pong,
    ];
    for kind in kinds {
        let tag = kind.to_u8();
        assert_eq!(MessageKind::from_u8(tag).unwrap(), kind);
    }
    assert!(MessageKind::from_u8(99).is_err());
}

#[test]
fn test_write_and_read_frame() {
    let payload = b"ghostmesh wire protocol verification payload";
    let mut buf = Vec::new();
    write_frame(&mut buf, payload).unwrap();
    let mut cursor = Cursor::new(buf);
    let decoded = read_frame(&mut cursor).unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn test_oversized_frame_rejection() {
    let mut invalid_header = Vec::new();
    let excessive_len = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
    invalid_header.extend_from_slice(&excessive_len);
    let mut cursor = Cursor::new(invalid_header);
    let result = read_frame(&mut cursor);
    assert!(result.is_err());
}

fn assert_unexpected_eof(bytes: &[u8]) {
    let mut cursor = Cursor::new(bytes);
    match read_frame(&mut cursor) {
        Err(WireError::Io(err)) => assert_eq!(err.kind(), ErrorKind::UnexpectedEof),
        other => panic!("expected UnexpectedEof, got {other:?}"),
    }
}

#[test]
fn test_truncated_length_prefix_returns_unexpected_eof() {
    let prefix = 16u32.to_be_bytes();
    for len in 0..4 {
        assert_unexpected_eof(&prefix[..len]);
    }
}

#[test]
fn test_truncated_payload_returns_unexpected_eof() {
    let declared_len = 8u32.to_be_bytes();
    for payload_len in [0usize, 1, 7] {
        let mut frame = Vec::from(declared_len);
        frame.resize(4 + payload_len, 0xAB);
        assert_unexpected_eof(&frame);
    }
}
