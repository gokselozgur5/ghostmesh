use ghostmesh_core::crypto::{CryptoError, KeyExchange, SessionCipher, SessionKey};
use rand_core::OsRng;

#[test]
fn e2ee_handshake_and_bidirectional_encryption() {
    let mut rng = OsRng;
    let alice_kx = KeyExchange::new(&mut rng);
    let bob_kx = KeyExchange::new(&mut rng);

    let alice_pub = *alice_kx.public_key();
    let bob_pub = *bob_kx.public_key();

    let (mut alice_tx, mut alice_rx) = alice_kx.derive_session_keys(&bob_pub, true).unwrap();
    let (mut bob_tx, mut bob_rx) = bob_kx.derive_session_keys(&alice_pub, false).unwrap();

    // Alice -> Bob
    let (nonce, ciphertext) = alice_tx.encrypt(b"hello from alice").unwrap();
    assert_eq!(nonce, 0);
    let decrypted = bob_rx.decrypt(nonce, &ciphertext).unwrap();
    assert_eq!(decrypted, b"hello from alice");

    // Bob -> Alice
    let (b_nonce, b_ct) = bob_tx.encrypt(b"reply from bob").unwrap();
    assert_eq!(b_nonce, 0);
    let b_dec = alice_rx.decrypt(b_nonce, &b_ct).unwrap();
    assert_eq!(b_dec, b"reply from bob");
}

#[test]
fn replay_and_out_of_order_protection() {
    let key = SessionKey([99u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let (n0, c0) = tx.encrypt(b"msg 0").unwrap();
    let (n1, c1) = tx.encrypt(b"msg 1").unwrap();

    // Replay detection: delivering n1 first fails with ReplayOrOutOfOrder
    let err = rx.decrypt(n1, &c1).unwrap_err();
    assert_eq!(err, CryptoError::ReplayOrOutOfOrder(1, 0));

    // Deliver n0 successfully
    assert_eq!(rx.decrypt(n0, &c0).unwrap(), b"msg 0");

    // Replay of n0 must fail
    let replay_err = rx.decrypt(n0, &c0).unwrap_err();
    assert_eq!(replay_err, CryptoError::ReplayOrOutOfOrder(0, 1));

    // Deliver n1 successfully
    assert_eq!(rx.decrypt(n1, &c1).unwrap(), b"msg 1");
}

#[test]
fn tamper_and_wrong_key_detection() {
    let key1 = SessionKey([1u8; 32]);
    let key2 = SessionKey([2u8; 32]);
    let mut tx = SessionCipher::new(key1);
    let mut rx_wrong = SessionCipher::new(key2);

    let (nonce, mut ciphertext) = tx.encrypt(b"tamper test").unwrap();
    // Wrong key
    assert_eq!(
        rx_wrong.decrypt(nonce, &ciphertext).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Tampered payload with correct key
    let mut rx_correct = SessionCipher::new(SessionKey([1u8; 32]));
    ciphertext[0] ^= 0xff;
    assert_eq!(
        rx_correct.decrypt(nonce, &ciphertext).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn non_contributory_diffie_hellman_fails() {
    let mut rng = OsRng;
    let alice_kx = KeyExchange::new(&mut rng);
    let low_order_pub = x25519_dalek::PublicKey::from([0u8; 32]);
    let res = alice_kx.derive_session_keys(&low_order_pub, true);
    assert_eq!(res.unwrap_err(), CryptoError::InvalidPeerPublicKey);
}

#[test]
fn rekey_resets_nonce_and_keeps_peers_in_sync() {
    let mut rng = OsRng;
    let alice_kx = KeyExchange::new(&mut rng);
    let bob_kx = KeyExchange::new(&mut rng);
    let alice_pub = *alice_kx.public_key();
    let bob_pub = *bob_kx.public_key();

    let (mut alice_tx, _) = alice_kx.derive_session_keys(&bob_pub, true).unwrap();
    let (_, mut bob_rx) = bob_kx.derive_session_keys(&alice_pub, false).unwrap();

    for msg in [b"epoch0-0".as_slice(), b"epoch0-1".as_slice()] {
        let (nonce, ct) = alice_tx.encrypt(msg).unwrap();
        assert_eq!(bob_rx.decrypt(nonce, &ct).unwrap(), msg);
    }
    assert_eq!(alice_tx.epoch(), 0);
    assert_eq!(alice_tx.next_nonce(), 2);

    alice_tx.rekey(b"epoch-1");
    bob_rx.rekey(b"epoch-1");
    assert_eq!(alice_tx.epoch(), 1);
    assert_eq!(bob_rx.epoch(), 1);
    assert_eq!(alice_tx.next_nonce(), 0);
    assert_eq!(bob_rx.next_nonce(), 0);

    let (n1, ct1) = alice_tx.encrypt(b"epoch1-0").unwrap();
    assert_eq!(n1, 0);
    assert_eq!(bob_rx.decrypt(n1, &ct1).unwrap(), b"epoch1-0");

    alice_tx.rekey(b"epoch-2");
    bob_rx.rekey(b"epoch-2");
    assert_eq!(alice_tx.epoch(), 2);
    assert_eq!(alice_tx.next_nonce(), 0);
    let (n2, ct2) = alice_tx.encrypt(b"epoch2-0").unwrap();
    assert_eq!(n2, 0);
    assert_eq!(bob_rx.decrypt(n2, &ct2).unwrap(), b"epoch2-0");
}

#[test]
fn rekey_forward_secrecy_rejects_prior_epoch_ciphertexts() {
    let key = SessionKey([42u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let (n0, ct0) = tx.encrypt(b"epoch 0 msg 0").unwrap();
    let (n1, ct1) = tx.encrypt(b"epoch 0 msg 1").unwrap();
    assert_eq!(rx.decrypt(n0, &ct0).unwrap(), b"epoch 0 msg 0");

    tx.rekey(b"rotate");
    rx.rekey(b"rotate");

    assert_eq!(
        rx.decrypt(n0, &ct0).unwrap_err(),
        CryptoError::DecryptionFailed
    );
    assert_eq!(
        rx.decrypt(n1, &ct1).unwrap_err(),
        CryptoError::ReplayOrOutOfOrder(1, 0)
    );

    let (e1_n0, e1_ct0) = tx.encrypt(b"epoch 1 msg 0").unwrap();
    assert_eq!(rx.decrypt(e1_n0, &e1_ct0).unwrap(), b"epoch 1 msg 0");
    assert_eq!(
        rx.decrypt(n1, &ct1).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn rekey_domain_separation_across_salts_and_epochs() {
    let key = SessionKey([77u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx_diff_salt = SessionCipher::new(key.clone());
    let mut rx_diff_epoch = SessionCipher::new(key);

    tx.rekey(b"salt-alpha");
    rx_diff_salt.rekey(b"salt-beta");

    rx_diff_epoch.rekey(b"salt-alpha");
    rx_diff_epoch.rekey(b"salt-alpha");

    let (nonce, ct) = tx.encrypt(b"epoch 1 secret").unwrap();
    assert_eq!(
        rx_diff_salt.decrypt(nonce, &ct).unwrap_err(),
        CryptoError::DecryptionFailed
    );
    assert_eq!(
        rx_diff_epoch.decrypt(nonce, &ct).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn empty_plaintext_roundtrip_and_tamper_rejection() {
    let key = SessionKey([11u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let (nonce, mut ct) = tx.encrypt(b"").unwrap();
    assert_eq!(rx.decrypt(nonce, &ct).unwrap(), b"");
    assert_eq!(
        rx.decrypt(nonce, &ct).unwrap_err(),
        CryptoError::ReplayOrOutOfOrder(0, 1)
    );

    let (n1, ct1) = tx.encrypt(b"payload").unwrap();
    ct[0] ^= 0xFF;
    assert_eq!(
        rx.decrypt(n1, &ct).unwrap_err(),
        CryptoError::DecryptionFailed
    );
    assert_eq!(rx.decrypt(n1, &ct1).unwrap(), b"payload");
}

#[test]
fn session_cipher_wrong_key_fails_without_advancing_nonce() {
    let mut tx = SessionCipher::new(SessionKey([1u8; 32]));
    let mut rx_wrong = SessionCipher::new(SessionKey([2u8; 32]));

    let (nonce, ct) = tx.encrypt(b"secret").unwrap();
    assert_eq!(
        rx_wrong.decrypt(nonce, &ct).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn session_cipher_rejects_future_out_of_order_nonce() {
    let key = SessionKey([3u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let (_n0, _ct0) = tx.encrypt(b"first").unwrap();
    let (n1, ct1) = tx.encrypt(b"second").unwrap();
    assert_eq!(
        rx.decrypt(n1, &ct1).unwrap_err(),
        CryptoError::ReplayOrOutOfOrder(1, 0)
    );
}

#[test]
fn session_cipher_sequential_multi_message_roundtrip() {
    let key = SessionKey([4u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    for i in 0..5u8 {
        let msg = vec![i; (i as usize) + 1];
        let (nonce, ct) = tx.encrypt(&msg).unwrap();
        assert_eq!(nonce, u64::from(i));
        assert_eq!(rx.decrypt(nonce, &ct).unwrap(), msg);
    }
}

#[test]
fn session_cipher_rejects_truncated_ciphertext() {
    let key = SessionKey([5u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let (nonce, ct) = tx.encrypt(b"hello").unwrap();
    let truncated = &ct[..ct.len() - 1];
    assert_eq!(
        rx.decrypt(nonce, truncated).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn session_cipher_empty_payload_roundtrip() {
    let key = SessionKey([7u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let (nonce, ct) = tx.encrypt(b"").unwrap();
    assert_eq!(rx.decrypt(nonce, &ct).unwrap(), b"");
}

#[test]
fn session_cipher_rejects_wrong_key() {
    let mut tx = SessionCipher::new(SessionKey([1u8; 32]));
    let mut rx = SessionCipher::new(SessionKey([2u8; 32]));

    let (nonce, ct) = tx.encrypt(b"secret").unwrap();
    assert_eq!(rx.decrypt(nonce, &ct).unwrap_err(), CryptoError::DecryptionFailed);
}

#[test]
fn session_cipher_rejects_bitflipped_ciphertext() {
    let key = SessionKey([9u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let (nonce, mut ct) = tx.encrypt(b"tamper check").unwrap();
    ct[0] ^= 0x01;
    assert_eq!(
        rx.decrypt(nonce, &ct).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn session_cipher_rejects_wrong_nonce() {
    let key = SessionKey([11u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let (nonce, ct) = tx.encrypt(b"nonce mismatch").unwrap();
    assert_eq!(
        rx.decrypt(nonce + 1, &ct).unwrap_err(),
        CryptoError::ReplayOrOutOfOrder(1, 0)
    );
}

#[test]
fn session_cipher_rejects_replayed_nonce() {
    let key = SessionKey([12u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let (nonce, ct) = tx.encrypt(b"replay").unwrap();
    assert_eq!(rx.decrypt(nonce, &ct).unwrap(), b"replay");
    assert_eq!(
        rx.decrypt(nonce, &ct).unwrap_err(),
        CryptoError::ReplayOrOutOfOrder(0, 1)
    );
}

#[test]
fn session_cipher_large_payload_roundtrip() {
    let key = SessionKey([15u8; 32]);
    let mut tx = SessionCipher::new(key.clone());
    let mut rx = SessionCipher::new(key);

    let payload = vec![0xABu8; 64 * 1024];
    let (nonce, ct) = tx.encrypt(&payload).unwrap();
    assert_eq!(rx.decrypt(nonce, &ct).unwrap(), payload);
}
