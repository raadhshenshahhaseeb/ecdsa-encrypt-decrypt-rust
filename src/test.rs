use cryptic::Cryptic;

#[test]
fn ecdh_encrypt_sign_roundtrip() {
    // secp256k1 keys by default
    let a_priv = Cryptic::new_key().unwrap();
    let b_priv = Cryptic::new_key().unwrap();

    let a = Cryptic::new(&a_priv).unwrap();
    let b = Cryptic::new(&b_priv).unwrap();

    let msg = "this is a message";

    // ECDH both ways -> same AES key
    let k_ab = a.get_shared_key(b.get_public_key()).unwrap();
    let k_ba = b.get_shared_key(a.get_public_key()).unwrap();
    assert_eq!(k_ab, k_ba);

    let nonce = a.gen_nonce();
    let (h, ct) = a.encrypt_and_get_hash(k_ab, nonce, msg.as_bytes()).unwrap();

    let pt = b.decrypt_message(k_ba, &ct, nonce).unwrap();
    assert_eq!(pt, msg);

    let sig = a.sign(h).unwrap();
    assert!(b.verify_signature(a.get_public_key(), &sig, &h));
}

#[test]
fn bad_private_key_is_rejected() {
    // Not hex
    assert!(Cryptic::new("zzzz").is_err());
    // Wrong length
    assert!(Cryptic::new("00").is_err());
}
