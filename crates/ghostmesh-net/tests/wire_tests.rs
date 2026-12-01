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

fn assert_frame_too_large<T: std::fmt::Debug>(res: Result<T, WireError>, expected_len: usize) {
    match res {
        Err(WireError::FrameTooLarge(got, max)) => {
            assert_eq!(got, expected_len);
            assert_eq!(max, MAX_FRAME_BYTES);
        }
        other => panic!("expected FrameTooLarge({expected_len}), got {other:?}"),
    }
}

#[test]
fn test_exact_max_frame_bytes_roundtrip() {
    let payload = vec![0x5A; MAX_FRAME_BYTES];
    let mut buf = Vec::new();
    write_frame(&mut buf, &payload).unwrap();
    assert_eq!(buf.len(), 4 + MAX_FRAME_BYTES);
    assert_eq!(&buf[..4], &(MAX_FRAME_BYTES as u32).to_be_bytes());
    let decoded = read_frame(&mut Cursor::new(&buf)).unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn test_oversized_write_frame_rejection() {
    let oversized = vec![0xA5; MAX_FRAME_BYTES + 1];
    let mut buf = Vec::new();
    assert_frame_too_large(write_frame(&mut buf, &oversized), MAX_FRAME_BYTES + 1);
    assert!(buf.is_empty());
}

#[test]
fn test_oversized_frame_rejection() {
    for excessive_len in [MAX_FRAME_BYTES + 1, u32::MAX as usize] {
        let mut invalid_header = Vec::new();
        invalid_header.extend_from_slice(&(excessive_len as u32).to_be_bytes());
        let mut cursor = Cursor::new(invalid_header);
        assert_frame_too_large(read_frame(&mut cursor), excessive_len);
    }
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
