use anyhow::Result;
use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    crypto::NoiseKeypair,
    noise::{
        INITIATION_LEN, INITIATION_PAYLOAD_LEN, MAX_MESSAGE_SIZE, MAX_PLAINTEXT_SIZE,
        MSG_TYPE_INITIATION, MSG_TYPE_RESPONSE, NoiseStream, RESPONSE_LEN, RESPONSE_PAYLOAD_LEN,
        SymmetricState, protocol_version_prologue,
    },
};

pub fn build_client_init(
    client_key: &NoiseKeypair,
    server_pub: &[u8; 32],
    protocol_version: u16,
) -> Result<(Vec<u8>, NoiseKeypair, SymmetricState)> {
    let mut s = SymmetricState::new();
    s.mix_hash(&protocol_version_prologue(protocol_version));
    s.mix_hash(server_pub);

    let client_eph = NoiseKeypair::generate();
    s.mix_hash(&client_eph.public);
    let es_cipher = s.mix_dh(&client_eph, server_pub)?;
    let enc_pub = s.encrypt_and_hash(&es_cipher, &client_key.public)?;
    let ss_cipher = s.mix_dh(client_key, server_pub)?;
    let tag = s.encrypt_and_hash(&ss_cipher, &[])?;

    let mut init = Vec::with_capacity(INITIATION_LEN);
    init.extend_from_slice(&protocol_version.to_be_bytes());
    init.push(MSG_TYPE_INITIATION);
    init.extend_from_slice(&(INITIATION_PAYLOAD_LEN as u16).to_be_bytes());
    init.extend_from_slice(&client_eph.public);
    init.extend_from_slice(&enc_pub);
    init.extend_from_slice(&tag);
    Ok((init, client_eph, s))
}

pub async fn finish_client_handshake<T: AsyncRead + AsyncWrite + Unpin>(
    mut io: T,
    client_key: &NoiseKeypair,
    client_eph: &NoiseKeypair,
    server_pub: &[u8; 32],
    protocol_version: u16,
    mut s: SymmetricState,
) -> Result<NoiseStream<T>> {
    let mut resp = [0u8; RESPONSE_LEN];
    io.read_exact(&mut resp).await?;
    assert_eq!(resp[0], MSG_TYPE_RESPONSE);
    assert_eq!(
        u16::from_be_bytes([resp[1], resp[2]]) as usize,
        RESPONSE_PAYLOAD_LEN
    );

    let mut srv_eph = [0u8; 32];
    srv_eph.copy_from_slice(&resp[3..35]);
    s.mix_hash(&srv_eph);
    let _ = s.mix_dh(client_eph, &srv_eph)?;
    let se_cipher = s.mix_dh(client_key, &srv_eph)?;
    let _ = s.decrypt_and_hash(&se_cipher, &resp[35..51])?;

    let (c1, c2) = s.split()?;
    Ok(NoiseStream {
        inner: io,
        peer_machine_key: *server_pub,
        protocol_version,
        rx_cipher: c2,
        rx_nonce: 0,
        tx_cipher: c1,
        tx_nonce: 0,
        raw_rx: BytesMut::with_capacity(MAX_MESSAGE_SIZE),
        plaintext_rx: BytesMut::with_capacity(MAX_PLAINTEXT_SIZE),
        wire_tx: BytesMut::with_capacity(MAX_MESSAGE_SIZE),
    })
}

#[tokio::test]
async fn test_noise_ik_handshake_and_transport() -> Result<()> {
    let server_key = NoiseKeypair::generate();
    let client_key = NoiseKeypair::generate();
    let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);

    let server_key_clone = server_key.clone();
    let server_task = tokio::spawn(async move {
        let mut stream = NoiseStream::accept_server(server_io, &server_key_clone, None).await?;
        let mut buf = vec![0u8; 9000];
        stream.read_exact(&mut buf).await?;
        stream.write_all(b"pong-ts2021").await?;
        stream.flush().await?;
        Ok::<(String, u16, Vec<u8>), anyhow::Error>((
            stream.peer_machine_key_hex(),
            stream.protocol_version(),
            buf,
        ))
    });

    let (init, client_eph, state) = build_client_init(&client_key, &server_key.public, 106)?;
    client_io.write_all(&init).await?;
    client_io.flush().await?;
    let mut client_stream = finish_client_handshake(
        client_io,
        &client_key,
        &client_eph,
        &server_key.public,
        106,
        state,
    )
    .await?;

    let big_payload = vec![0xABu8; 9000];
    client_stream.write_all(&big_payload).await?;
    client_stream.flush().await?;

    let mut reply = [0u8; 11];
    client_stream.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"pong-ts2021");

    let (seen_peer, seen_ver, seen_payload) = server_task.await??;
    assert_eq!(seen_peer, client_key.public_key_hex());
    assert_eq!(seen_ver, 106);
    assert_eq!(seen_payload, big_payload);
    Ok(())
}
