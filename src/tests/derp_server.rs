use crypto_box::{PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey, aead::{Aead, AeadCore, OsRng}};
use std::net::SocketAddr;
use tokio::sync::mpsc;

use crate::{
    crypto::NoiseKeypair,
    derp_server::{EmbeddedDerpState, FRAME_RECV_PACKET, build_stun_response},
};

#[test]
fn test_stun_binding_response() {
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    req[8..20].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    let client: SocketAddr = "203.0.113.10:41641".parse().unwrap();
    let resp = build_stun_response(&req, client).expect("valid stun response");
    assert_eq!(&resp[0..2], &0x0101u16.to_be_bytes());
    assert_eq!(&resp[4..8], &0x2112_A442u32.to_be_bytes());
    assert_eq!(&resp[8..20], &req[8..20]);
    assert_eq!(&resp[20..22], &0x0020u16.to_be_bytes());
    let xport = u16::from_be_bytes([resp[26], resp[27]]) ^ 0x2112;
    assert_eq!(xport, 41641);
}

#[tokio::test]
async fn test_embedded_derp_relay_packet() {
    let kp = NoiseKeypair::generate();
    let state = EmbeddedDerpState::from_noise_key(&kp);
    let (tx, mut rx) = mpsc::channel(4);
    let from = [1u8; 32];
    let to = [2u8; 32];
    state.clients.write().await.insert(to, tx);
    assert!(state.relay_packet(from, to, b"wg-hello").await);
    let frame = rx.recv().await.unwrap();
    assert_eq!(frame[0], FRAME_RECV_PACKET);
    assert_eq!(&frame[5..37], &from);
    assert_eq!(&frame[37..], b"wg-hello");
}

#[test]
fn test_nacl_box_client_server_info_roundtrip() {
    let server_kp = NoiseKeypair::generate();
    let client_kp = NoiseKeypair::generate();
    let client_box = SalsaBox::new(
        &BoxPublicKey::from(server_kp.public),
        &BoxSecretKey::from(client_kp.secret),
    );
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let msg = br#"{"Version":2}"#;
    let ct = client_box.encrypt(&nonce, msg.as_slice()).unwrap();

    let server_box = SalsaBox::new(
        &BoxPublicKey::from(client_kp.public),
        &BoxSecretKey::from(server_kp.secret),
    );
    let pt = server_box.decrypt(&nonce, ct.as_slice()).unwrap();
    assert_eq!(pt, msg);
}
