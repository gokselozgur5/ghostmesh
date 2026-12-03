use ghostmesh_net::wire::*;
use std::io::{Cursor, ErrorKind};

const ALL_KINDS: [MessageKind; 6] = [
    MessageKind::HandshakeHello,
    MessageKind::CrdtDelta,
    MessageKind::FileManifest,
    MessageKind::FileChunk,
    MessageKind::Ping,
    MessageKind::Pong,
];

#[test]
fn test_message_kind_roundtrip() {
    for kind in ALL_KINDS {
        let tag = kind.to_u8();
        assert_eq!(MessageKind::from_u8(tag).unwrap(), kind);
    }
}

#[test]
fn test_unknown_message_kind_tags_rejected() {
    let valid_tags: Vec<u8> = ALL_KINDS.iter().map(|k| k.to_u8()).collect();
    for tag in 0u8..=u8::MAX {
        if valid_tags.contains(&tag) {
            continue;
        }
        assert!(
            matches!(MessageKind::from_u8(tag), Err(WireError::UnknownKind(got)) if got == tag)
        );
    }
    for boundary_tag in [0u8, 7u8, 99u8, u8::MAX] {
        let mut buf = Vec::new();
        write_frame(&mut buf, &[boundary_tag]).unwrap();
        let decoded = read_frame(&mut Cursor::new(&buf)).unwrap();
        assert!(
            matches!(MessageKind::from_u8(decoded[0]), Err(WireError::UnknownKind(got)) if got == boundary_tag)
        );
    }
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

#[test]
fn test_empty_raw_frame_roundtrip() {
    let mut buf = Vec::new();
    write_frame(&mut buf, &[]).unwrap();
    assert_eq!(buf, [0, 0, 0, 0]);
    let decoded = read_frame(&mut Cursor::new(&buf)).unwrap();
    assert!(decoded.is_empty());
}

#[test]
fn test_empty_payload_roundtrip_for_all_message_kinds() {
    let mut stream = Vec::new();
    for kind in ALL_KINDS {
        let mut single = Vec::new();
        write_frame(&mut single, &[kind.to_u8()]).unwrap();
        let decoded = read_frame(&mut Cursor::new(&single)).unwrap();
        assert_eq!(decoded, vec![kind.to_u8()]);
        assert_eq!(MessageKind::from_u8(decoded[0]).unwrap(), kind);
        assert!(decoded[1..].is_empty());
        stream.extend_from_slice(&single);
    }
    let mut cursor = Cursor::new(&stream);
    for expected in ALL_KINDS {
        let decoded = read_frame(&mut cursor).unwrap();
        assert_eq!(MessageKind::from_u8(decoded[0]).unwrap(), expected);
        assert!(decoded[1..].is_empty());
    }
    assert_unexpected_eof(&stream[stream.len()..]);
}

#[test]
fn test_typed_frame_roundtrip_and_empty_payload() {
    let mut buf = Vec::new();
    for kind in ALL_KINDS {
        ghostmesh_net::wire::write_typed_frame(&mut buf, kind, b"payload").unwrap();
    }
    ghostmesh_net::wire::write_typed_frame(&mut buf, MessageKind::Ping, &[]).unwrap();

    let mut cursor = Cursor::new(&buf);
    for expected in ALL_KINDS {
        let (kind, payload) = ghostmesh_net::wire::read_typed_frame(&mut cursor).unwrap();
        assert_eq!(kind, expected);
        assert_eq!(payload, b"payload");
    }
    let (kind, empty) = ghostmesh_net::wire::read_typed_frame(&mut cursor).unwrap();
    assert_eq!(kind, MessageKind::Ping);
    assert!(empty.is_empty());
}

#[test]
fn test_typed_frame_rejects_empty_raw_unknown_kind_and_oversized() {
    let mut empty_raw = Vec::new();
    write_frame(&mut empty_raw, &[]).unwrap();
    let err = ghostmesh_net::wire::read_typed_frame(&mut Cursor::new(&empty_raw)).unwrap_err();
    assert!(matches!(err, WireError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof));

    let mut bad_tag = Vec::new();
    write_frame(&mut bad_tag, &[250, 1, 2]).unwrap();
    let err = ghostmesh_net::wire::read_typed_frame(&mut Cursor::new(&bad_tag)).unwrap_err();
    assert!(matches!(err, WireError::UnknownKind(250)));

    let mut out = Vec::new();
    let too_big = vec![0u8; MAX_FRAME_BYTES];
    let err = ghostmesh_net::wire::write_typed_frame(&mut out, MessageKind::FileChunk, &too_big)
        .unwrap_err();
    assert!(matches!(err, WireError::FrameTooLarge(len, MAX_FRAME_BYTES) if len == MAX_FRAME_BYTES + 1));
}

#[test]
fn test_empty_raw_frame_roundtrip_edge() {
    let mut buf = Vec::new();
    write_frame(&mut buf, &[]).unwrap();
    let decoded = ghostmesh_net::wire::read_frame(&mut Cursor::new(&buf)).unwrap();
    assert!(decoded.is_empty());
}

#[test]
fn test_truncated_length_prefix_partial_header() {
    let partial_len = [0u8, 0u8];
    let err = ghostmesh_net::wire::read_frame(&mut Cursor::new(&partial_len)).unwrap_err();
    assert!(matches!(err, WireError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof));
}

#[test]
fn test_truncated_frame_payload_returns_unexpected_eof() {
    let mut buf = Vec::new();
    write_frame(&mut buf, b"hello world").unwrap();
    let truncated = &buf[..buf.len() - 3];
    let err = ghostmesh_net::wire::read_frame(&mut Cursor::new(truncated)).unwrap_err();
    assert!(matches!(err, WireError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof));
}

#[test]
fn test_sequential_typed_frames_preserve_order() {
    let mut buf = Vec::new();
    ghostmesh_net::wire::write_typed_frame(&mut buf, MessageKind::Ping, b"a").unwrap();
    ghostmesh_net::wire::write_typed_frame(&mut buf, MessageKind::Pong, b"bb").unwrap();

    let mut cursor = Cursor::new(&buf);
    let (k1, p1) = ghostmesh_net::wire::read_typed_frame(&mut cursor).unwrap();
    let (k2, p2) = ghostmesh_net::wire::read_typed_frame(&mut cursor).unwrap();
    assert_eq!((k1, p1), (MessageKind::Ping, b"a".to_vec()));
    assert_eq!((k2, p2), (MessageKind::Pong, b"bb".to_vec()));
}

#[test]
fn test_write_and_read_frame_zero_length_payload() {
    let mut buf = Vec::new();
    ghostmesh_net::wire::write_frame(&mut buf, b"").unwrap();
    let mut cursor = Cursor::new(&buf);
    let out = ghostmesh_net::wire::read_frame(&mut cursor).unwrap();
    assert!(out.is_empty());
}

#[test]
fn test_read_frame_empty_stream_returns_unexpected_eof() {
    let mut cursor = Cursor::new(Vec::<u8>::new());
    let err = ghostmesh_net::wire::read_frame(&mut cursor).unwrap_err();
    assert!(matches!(err, WireError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof));
}

#[test]
fn test_read_typed_frame_empty_stream_returns_unexpected_eof() {
    let mut cursor = Cursor::new(Vec::<u8>::new());
    let err = ghostmesh_net::wire::read_typed_frame(&mut cursor).unwrap_err();
    assert!(matches!(err, WireError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof));
}

#[test]
fn test_typed_frame_single_byte_payload_roundtrip() {
    let mut buf = Vec::new();
    ghostmesh_net::wire::write_typed_frame(&mut buf, MessageKind::Ping, &[0x42]).unwrap();
    let mut cursor = Cursor::new(&buf);
    let (kind, payload) = ghostmesh_net::wire::read_typed_frame(&mut cursor).unwrap();
    assert_eq!(kind, MessageKind::Ping);
    assert_eq!(payload, vec![0x42]);
}

#[test]
fn test_read_frame_truncated_header_returns_unexpected_eof() {
    let mut cursor = Cursor::new(vec![0x00, 0x01]);
    let err = ghostmesh_net::wire::read_frame(&mut cursor).unwrap_err();
    assert!(matches!(err, WireError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof));
}

#[test]
fn test_read_frame_truncated_payload_returns_unexpected_eof() {
    let mut buf = Vec::new();
    ghostmesh_net::wire::write_frame(&mut buf, b"hello world").unwrap();
    buf.truncate(buf.len() - 3);
    let mut cursor = Cursor::new(&buf);
    let err = ghostmesh_net::wire::read_frame(&mut cursor).unwrap_err();
    assert!(matches!(err, WireError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof));
}

#[test]
fn test_typed_frame_empty_payload_roundtrip() {
    let mut buf = Vec::new();
    ghostmesh_net::wire::write_typed_frame(&mut buf, MessageKind::Pong, b"").unwrap();
    let mut cursor = Cursor::new(&buf);
    let (kind, payload) = ghostmesh_net::wire::read_typed_frame(&mut cursor).unwrap();
    assert_eq!(kind, MessageKind::Pong);
    assert!(payload.is_empty());
}

#[test]
fn test_multiple_sequential_frames_roundtrip() {
    let mut buf = Vec::new();
    ghostmesh_net::wire::write_frame(&mut buf, b"first").unwrap();
    ghostmesh_net::wire::write_frame(&mut buf, b"second").unwrap();
    let mut cursor = Cursor::new(&buf);
    assert_eq!(ghostmesh_net::wire::read_frame(&mut cursor).unwrap(), b"first");
    assert_eq!(ghostmesh_net::wire::read_frame(&mut cursor).unwrap(), b"second");
}
