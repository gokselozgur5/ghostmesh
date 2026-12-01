use ghostmesh_core::identity::PeerIdentity;
use ghostmesh_net::handshake::*;
use std::collections::HashSet;
use std::net::{TcpListener, TcpStream};
use std::thread;

#[test]
fn test_loopback_encrypted_handshake() {
    let mut rng = rand_core::OsRng;
    let alice_identity = PeerIdentity::generate(&mut rng);
    let bob_identity = PeerIdentity::generate(&mut rng);
    let alice_id = alice_identity.peer_id();
    let bob_id = bob_identity.peer_id();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut rng = rand_core::OsRng;
        let mut bob_enc = server_handshake(stream, &bob_identity, &mut rng).unwrap();
        assert_eq!(bob_enc.remote_peer(), alice_id);

        let msg = bob_enc.recv_encrypted().unwrap();
        assert_eq!(msg, b"hello bob from alice");
        bob_enc.send_encrypted(b"hello alice from bob").unwrap();
    });

    let client_stream = TcpStream::connect(server_addr).unwrap();
    let mut alice_enc = client_handshake(client_stream, &alice_identity, &mut rng).unwrap();
    assert_eq!(alice_enc.remote_peer(), bob_id);

    alice_enc.send_encrypted(b"hello bob from alice").unwrap();
    let reply = alice_enc.recv_encrypted().unwrap();
    assert_eq!(reply, b"hello alice from bob");

    server_handle.join().unwrap();
}

#[test]
fn test_tampered_signature_rejection() {
    let mut rng = rand_core::OsRng;
    let alice_identity = PeerIdentity::generate(&mut rng);
    let kx = ghostmesh_core::KeyExchange::new(&mut rng);
    let mut hello = HandshakeHello::new(&alice_identity, kx.public_key(), INITIATOR_ROLE);

    // Tamper with signature
    if let Some(byte) = hello.signature.first_mut() {
        *byte ^= 0xff;
    }
    assert!(hello.verify(INITIATOR_ROLE).is_err());
}

#[test]
fn test_uks_mitm_identity_substitution_rejected() {
    let mut rng = rand_core::OsRng;
    let alice = PeerIdentity::generate(&mut rng);
    let bob = PeerIdentity::generate(&mut rng);
    let mallory = PeerIdentity::generate(&mut rng);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bob_addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut rng = rand_core::OsRng;
        server_handshake(stream, &bob, &mut rng)
    });

    let stream = TcpStream::connect(bob_addr).unwrap();
    let kx_alice = ghostmesh_core::KeyExchange::new(&mut rng);
    // Mallory re-signs Alice's ephemeral key with Mallory's identity
    let mallory_hello = HandshakeHello::new(&mallory, kx_alice.public_key(), INITIATOR_ROLE);
    let mut mallory_stream = stream;
    let frame = serde_json::to_vec(&mallory_hello).unwrap();
    ghostmesh_net::wire::write_frame(&mut mallory_stream, &frame).unwrap();

    // Alice expects Bob to talk to Alice, but Bob thinks he's talking to Mallory
    let bob_resp_frame = ghostmesh_net::wire::read_frame(&mut mallory_stream).unwrap();
    let bob_hello: HandshakeHello = serde_json::from_slice(&bob_resp_frame).unwrap();

    let mut alice_transcript = Vec::with_capacity(160);
    alice_transcript.extend_from_slice(&alice.peer_id().0);
    alice_transcript.extend_from_slice(alice.verifying_key().as_bytes());
    alice_transcript.extend_from_slice(kx_alice.public_key().as_bytes());
    alice_transcript.extend_from_slice(&bob_hello.peer_id.0);
    alice_transcript.extend_from_slice(&bob_hello.verifying_key_bytes);
    alice_transcript.extend_from_slice(&bob_hello.ephemeral_public);

    // Alice verifies Bob's signature with Alice's identity in transcript -> must fail because Bob signed with Mallory's identity!
    assert!(bob_hello.verify_server(&alice_transcript).is_err());

    // Close client connection so server does not hang waiting for finish frame
    drop(mallory_stream);
    let server_res = server_handle.join().unwrap();
    assert!(server_res.is_err());
}

#[test]
fn test_allowlist_handshake_accepts_and_rejects() {
    let mut rng = rand_core::OsRng;
    let alice = PeerIdentity::generate(&mut rng);
    let bob = PeerIdentity::generate(&mut rng);
    let eve = PeerIdentity::generate(&mut rng);
    let (alice_id, bob_id, eve_id) = (alice.peer_id(), bob.peer_id(), eve.peer_id());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let mut r = rand_core::OsRng;
        let allow = HashSet::from([alice_id]);
        let (s1, _) = listener.accept().unwrap();
        assert!(server_handshake_with_allowlist(s1, &bob, &mut r, Some(&allow)).is_ok());
        let (s2, _) = listener.accept().unwrap();
        let rej = server_handshake_with_allowlist(s2, &bob, &mut r, Some(&allow));
        assert!(matches!(rej, Err(HandshakeError::UntrustedPeer(p)) if p == eve_id));
        let (s3, _) = listener.accept().unwrap();
        let _ = server_handshake_with_allowlist(s3, &bob, &mut r, None);
    });

    let bob_only = HashSet::from([bob_id]);
    let s1 = TcpStream::connect(addr).unwrap();
    assert!(client_handshake_with_allowlist(s1, &alice, &mut rng, Some(&bob_only)).is_ok());
    let s2 = TcpStream::connect(addr).unwrap();
    assert!(client_handshake_with_allowlist(s2, &eve, &mut rng, None).is_err());
    let s3 = TcpStream::connect(addr).unwrap();
    let empty = HashSet::new();
    let cli_rej = client_handshake_with_allowlist(s3, &alice, &mut rng, Some(&empty));
    assert!(matches!(cli_rej, Err(HandshakeError::UntrustedPeer(p)) if p == bob_id));
    srv.join().unwrap();
}

fn connect_encrypted_pair() -> (EncryptedStream, EncryptedStream) {
    let mut rng = rand_core::OsRng;
    let alice = PeerIdentity::generate(&mut rng);
    let bob = PeerIdentity::generate(&mut rng);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        server_handshake(s, &bob, &mut rand_core::OsRng).unwrap()
    });
    let cli = client_handshake(TcpStream::connect(addr).unwrap(), &alice, &mut rng).unwrap();
    (cli, srv.join().unwrap())
}

#[test]
fn test_encrypted_stream_rekey_roundtrip() {
    let (mut alice, mut bob) = connect_encrypted_pair();
    assert_eq!(alice.epoch(), (0, 0));
    assert_eq!(bob.epoch(), (0, 0));

    alice.send_encrypted(b"epoch-0").unwrap();
    assert_eq!(bob.recv_encrypted().unwrap(), b"epoch-0");

    for (expected_epoch, salt) in [(1, b"salt-epoch-1"), (2, b"salt-epoch-2")] {
        alice.rekey(salt);
        bob.rekey(salt);
        assert_eq!(alice.epoch(), (expected_epoch, expected_epoch));
        assert_eq!(bob.epoch(), (expected_epoch, expected_epoch));

        alice.send_encrypted(b"c2s-rekeyed").unwrap();
        assert_eq!(bob.recv_encrypted().unwrap(), b"c2s-rekeyed");
        bob.send_encrypted(b"s2c-rekeyed").unwrap();
        assert_eq!(alice.recv_encrypted().unwrap(), b"s2c-rekeyed");
    }
}

#[test]
fn test_encrypted_stream_rekey_salt_mismatch_rejected() {
    let (mut alice, mut bob) = connect_encrypted_pair();

    alice.rekey(b"salt-alpha");
    bob.rekey(b"salt-beta");
    assert_eq!(alice.epoch(), (1, 1));
    assert_eq!(bob.epoch(), (1, 1));

    alice.send_encrypted(b"desync-c2s").unwrap();
    let c2s_err = bob.recv_encrypted().unwrap_err();
    assert!(matches!(
        c2s_err,
        HandshakeError::Crypto(ghostmesh_core::CryptoError::DecryptionFailed)
    ));

    bob.send_encrypted(b"desync-s2c").unwrap();
    let s2c_err = alice.recv_encrypted().unwrap_err();
    assert!(matches!(
        s2c_err,
        HandshakeError::Crypto(ghostmesh_core::CryptoError::DecryptionFailed)
    ));
}

#[test]
fn test_handshake_rejects_role_swap() {
    let mut rng = rand_core::OsRng;
    let alice = PeerIdentity::generate(&mut rng);
    let bob = PeerIdentity::generate(&mut rng);

    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let bob_seed = bob.seed_bytes();
    let srv = thread::spawn(move || {
        let (s, _) = l1.accept().unwrap();
        server_handshake(
            s,
            &PeerIdentity::from_seed(&bob_seed),
            &mut rand_core::OsRng,
        )
    });
    let mut raw = TcpStream::connect(a1).unwrap();
    let kx = ghostmesh_core::KeyExchange::new(&mut rng);
    let swapped = HandshakeHello::new(&alice, kx.public_key(), RESPONDER_ROLE);
    ghostmesh_net::wire::write_frame(&mut raw, &serde_json::to_vec(&swapped).unwrap()).unwrap();
    assert!(matches!(
        srv.join().unwrap(),
        Err(HandshakeError::InvalidSignature)
    ));

    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let peer2 = thread::spawn(move || {
        let (s, _) = l2.accept().unwrap();
        client_handshake(s, &bob, &mut rand_core::OsRng)
    });
    let peer1_res = client_handshake(TcpStream::connect(a2).unwrap(), &alice, &mut rng);
    assert!(matches!(peer1_res, Err(HandshakeError::InvalidSignature)));
    assert!(matches!(
        peer2.join().unwrap(),
        Err(HandshakeError::InvalidSignature)
    ));
}

fn handshake_transcript(cli: &HandshakeHello, srv: &HandshakeHello) -> Vec<u8> {
    let mut t = Vec::with_capacity(192);
    t.extend_from_slice(&cli.peer_id.0);
    t.extend_from_slice(&cli.verifying_key_bytes);
    t.extend_from_slice(&cli.ephemeral_public);
    t.extend_from_slice(&srv.peer_id.0);
    t.extend_from_slice(&srv.verifying_key_bytes);
    t.extend_from_slice(&srv.ephemeral_public);
    t
}

#[test]
fn test_client_handshake_rejects_tampered_transcript() {
    let mut rng = rand_core::OsRng;
    let alice = PeerIdentity::generate(&mut rng);
    let bob = PeerIdentity::generate(&mut rng);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let cli = thread::spawn(move || {
        client_handshake(
            TcpStream::connect(addr).unwrap(),
            &alice,
            &mut rand_core::OsRng,
        )
    });
    let (mut stream, _) = listener.accept().unwrap();
    let cli_hello: HandshakeHello =
        serde_json::from_slice(&ghostmesh_net::wire::read_frame(&mut stream).unwrap()).unwrap();
    let kx = ghostmesh_core::KeyExchange::new(&mut rng);
    let placeholder = HandshakeHello::new(&bob, kx.public_key(), RESPONDER_ROLE);
    let mut tampered = handshake_transcript(&cli_hello, &placeholder);
    tampered[0] ^= 0xff;
    let srv_hello = HandshakeHello::new_server(&bob, kx.public_key(), &tampered);
    ghostmesh_net::wire::write_frame(&mut stream, &serde_json::to_vec(&srv_hello).unwrap())
        .unwrap();

    assert!(matches!(
        cli.join().unwrap(),
        Err(HandshakeError::InvalidSignature)
    ));
}

#[test]
fn test_server_handshake_rejects_tampered_transcript() {
    let mut rng = rand_core::OsRng;
    let alice = PeerIdentity::generate(&mut rng);
    let bob = PeerIdentity::generate(&mut rng);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        server_handshake(s, &bob, &mut rand_core::OsRng)
    });
    let mut stream = TcpStream::connect(addr).unwrap();
    let kx = ghostmesh_core::KeyExchange::new(&mut rng);
    let cli_hello = HandshakeHello::new(&alice, kx.public_key(), INITIATOR_ROLE);
    ghostmesh_net::wire::write_frame(&mut stream, &serde_json::to_vec(&cli_hello).unwrap())
        .unwrap();

    let srv_hello: HandshakeHello =
        serde_json::from_slice(&ghostmesh_net::wire::read_frame(&mut stream).unwrap()).unwrap();
    let mut transcript = handshake_transcript(&cli_hello, &srv_hello);
    let srv_kx = srv_hello.verify_server(&transcript).unwrap();
    transcript[0] ^= 0xff;

    let (mut tx, _) = kx
        .derive_session_keys_with_transcript(&srv_kx, true, &transcript)
        .unwrap();
    let (nonce, ct) = tx.encrypt(b"ghostmesh-handshake-finish-v1").unwrap();
    let mut finish = Vec::with_capacity(8 + ct.len());
    finish.extend_from_slice(&nonce.to_be_bytes());
    finish.extend_from_slice(&ct);
    ghostmesh_net::wire::write_frame(&mut stream, &finish).unwrap();

    assert!(matches!(
        srv.join().unwrap(),
        Err(HandshakeError::Crypto(
            ghostmesh_core::CryptoError::DecryptionFailed
        ))
    ));
}
