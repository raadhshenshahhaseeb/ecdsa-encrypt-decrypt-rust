use std::env;
use cryptic::Cryptic;

use elliptic_curve::rand_core::OsRng;

fn main() {
    // Args: <message> [curve]
    let args: Vec<String> = env::args().collect();
    let message = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "this is a message".to_string());
    let curve = args
        .get(2)
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "secp256k1".to_string());

    // Generate private keys for chosen curve
    let (sender_priv_hex, receiver_priv_hex) = match curve.as_str() {
        "secp256k1" | "k256" => (
            Cryptic::new_key().expect("gen k256 key"),
            Cryptic::new_key().expect("gen k256 key"),
        ),
        "p256" => {
            let a = p256::SecretKey::random(&mut OsRng);
            let b = p256::SecretKey::random(&mut OsRng);
            (hex::encode(a.to_bytes()), hex::encode(b.to_bytes()))
        }
        "p384" => {
            let a = p384::SecretKey::random(&mut OsRng);
            let b = p384::SecretKey::random(&mut OsRng);
            (hex::encode(a.to_bytes()), hex::encode(b.to_bytes()))
        }
        other => {
            eprintln!("Unsupported curve '{other}', using secp256k1.");
            (
                Cryptic::new_key().expect("gen k256 key"),
                Cryptic::new_key().expect("gen k256 key"),
            )
        }
    };

    let sender = Cryptic::new(&sender_priv_hex).expect("sender key init");
    let receiver = Cryptic::new(&receiver_priv_hex).expect("receiver key init");

    // ECDH -> AES key
    let shared_sender = sender.get_shared_key(receiver.get_public_key()).expect("ECDH");
    let shared_receiver = receiver.get_shared_key(sender.get_public_key()).expect("ECDH");
    assert_eq!(shared_sender, shared_receiver, "shared keys must match");

    // Encrypt -> hash -> sign
    let nonce = sender.gen_nonce();
    let (cipher_hash, ciphertext) =
        sender.encrypt_and_get_hash(shared_sender, nonce, message.as_bytes()).expect("encrypt");
    let signature = sender.sign(cipher_hash).expect("sign");

    // Decrypt & verify
    let decrypted = receiver
        .decrypt_message(shared_receiver, &ciphertext, nonce)
        .expect("decrypt");
    let ok = receiver.verify_signature(sender.get_public_key(), &signature, &cipher_hash);

    println!("Curve            : {curve}");
    println!("Original message : {message}");
    println!("Ciphertext (hex) : {}", hex::encode(&ciphertext));
    println!("Signature (DER)  : {}", hex::encode(&signature));
    println!("Decrypted        : {decrypted}");
    println!("Signature valid  : {ok}");
}
