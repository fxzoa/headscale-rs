use anyhow::{Result, bail};
use blake2::{Blake2s256, Digest};
use bytes::{Buf, BufMut, BytesMut};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::SimpleHkdf;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::crypto::NoiseKeypair;

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROTOCOL_VERSION_PREFIX: &[u8] = b"Tailscale Control Protocol v";

const MSG_TYPE_INITIATION: u8 = 1;
const MSG_TYPE_RESPONSE: u8 = 2;
const MSG_TYPE_ERROR: u8 = 3;
const MSG_TYPE_RECORD: u8 = 4;

const HEADER_LEN: usize = 3;
const INITIATION_HEADER_LEN: usize = 5;
const INITIATION_PAYLOAD_LEN: usize = 96;
pub const INITIATION_LEN: usize = INITIATION_HEADER_LEN + INITIATION_PAYLOAD_LEN;
const RESPONSE_PAYLOAD_LEN: usize = 48;
const RESPONSE_LEN: usize = HEADER_LEN + RESPONSE_PAYLOAD_LEN;

const AEAD_TAG_LEN: usize = 16;
const MAX_MESSAGE_SIZE: usize = 4096;
const MAX_CIPHERTEXT_SIZE: usize = MAX_MESSAGE_SIZE - HEADER_LEN;
const MAX_PLAINTEXT_SIZE: usize = MAX_CIPHERTEXT_SIZE - AEAD_TAG_LEN;

pub(crate) struct SymmetricState {
    h: [u8; 32],
    ck: [u8; 32],
}

impl SymmetricState {
    fn new() -> Self {
        let h: [u8; 32] = Blake2s256::digest(PROTOCOL_NAME).into();
        Self { h, ck: h }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Blake2s256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    fn mix_dh(&mut self, priv_key: &NoiseKeypair, peer_pub: &[u8; 32]) -> Result<ChaCha20Poly1305> {
        let shared = priv_key.diffie_hellman(peer_pub);
        let hk = SimpleHkdf::<Blake2s256>::new(Some(&self.ck), &shared);
        let mut okm = [0u8; 64];
        hk.expand(&[], &mut okm)
            .map_err(|_| anyhow::anyhow!("hkdf expand failed in mix_dh"))?;
        self.ck.copy_from_slice(&okm[..32]);
        ChaCha20Poly1305::new_from_slice(&okm[32..64])
            .map_err(|_| anyhow::anyhow!("invalid key size in mix_dh"))
    }

    fn encrypt_and_hash(&mut self, cipher: &ChaCha20Poly1305, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Nonce::from_slice(&[0u8; 12]);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &self.h,
                },
            )
            .map_err(|_| anyhow::anyhow!("handshake encryption failed"))?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, cipher: &ChaCha20Poly1305, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Nonce::from_slice(&[0u8; 12]);
        let pt = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &self.h,
                },
            )
            .map_err(|_| anyhow::anyhow!("handshake decryption failed"))?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    fn split(self) -> Result<(ChaCha20Poly1305, ChaCha20Poly1305)> {
        let hk = SimpleHkdf::<Blake2s256>::new(Some(&self.ck), &[]);
        let mut okm = [0u8; 64];
        hk.expand(&[], &mut okm)
            .map_err(|_| anyhow::anyhow!("hkdf expand failed in split"))?;
        let c1 = ChaCha20Poly1305::new_from_slice(&okm[..32])
            .map_err(|_| anyhow::anyhow!("invalid c1 key"))?;
        let c2 = ChaCha20Poly1305::new_from_slice(&okm[32..64])
            .map_err(|_| anyhow::anyhow!("invalid c2 key"))?;
        Ok((c1, c2))
    }
}

fn protocol_version_prologue(version: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROTOCOL_VERSION_PREFIX.len() + 5);
    out.extend_from_slice(PROTOCOL_VERSION_PREFIX);
    out.extend_from_slice(version.to_string().as_bytes());
    out
}

fn make_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_be_bytes());
    nonce
}

async fn send_handshake_error<T: AsyncWrite + Unpin>(io: &mut T, msg: &str) {
    let bytes = msg.as_bytes();
    let len = bytes.len().min(u16::MAX as usize);
    let mut frame = Vec::with_capacity(HEADER_LEN + len);
    frame.push(MSG_TYPE_ERROR);
    frame.extend_from_slice(&(len as u16).to_be_bytes());
    frame.extend_from_slice(&bytes[..len]);
    let _ = io.write_all(&frame).await;
    let _ = io.flush().await;
}

pub struct NoiseStream<T> {
    inner: T,
    peer_machine_key: [u8; 32],
    protocol_version: u16,
    rx_cipher: ChaCha20Poly1305,
    rx_nonce: u64,
    tx_cipher: ChaCha20Poly1305,
    tx_nonce: u64,
    raw_rx: BytesMut,
    plaintext_rx: BytesMut,
    wire_tx: BytesMut,
}

impl<T> NoiseStream<T> {
    pub fn peer_machine_key_hex(&self) -> String {
        format!("mkey:{}", hex::encode(self.peer_machine_key))
    }

    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> NoiseStream<T> {
    /// Performs the Tailscale TS2021 Noise_IK server handshake over `io`.
    pub async fn accept_server(
        mut io: T,
        server_key: &NoiseKeypair,
        optional_init: Option<&[u8]>,
    ) -> Result<Self> {
        let mut init = [0u8; INITIATION_LEN];
        if let Some(bytes) = optional_init {
            if bytes.len() != INITIATION_LEN {
                send_handshake_error(&mut io, "wrong handshake initiation size").await;
                bail!(
                    "wrong handshake initiation size: got {}, want {}",
                    bytes.len(),
                    INITIATION_LEN
                );
            }
            init.copy_from_slice(bytes);
        } else {
            io.read_exact(&mut init).await?;
        }

        let client_version = u16::from_be_bytes([init[0], init[1]]);
        if init[2] != MSG_TYPE_INITIATION {
            send_handshake_error(&mut io, "unexpected handshake message type").await;
            bail!("unexpected handshake message type: {}", init[2]);
        }
        let payload_len = u16::from_be_bytes([init[3], init[4]]) as usize;
        if payload_len != INITIATION_PAYLOAD_LEN {
            send_handshake_error(&mut io, "wrong handshake initiation length").await;
            bail!("wrong handshake initiation length: {payload_len}");
        }

        let mut s = SymmetricState::new();
        s.mix_hash(&protocol_version_prologue(client_version));
        s.mix_hash(&server_key.public);

        let mut eph_pub = [0u8; 32];
        eph_pub.copy_from_slice(&init[5..37]);
        s.mix_hash(&eph_pub);

        let es_cipher = s.mix_dh(server_key, &eph_pub)?;
        let peer_pub_vec = s.decrypt_and_hash(&es_cipher, &init[37..85])?;
        let peer_machine_key: [u8; 32] = peer_pub_vec
            .try_into()
            .map_err(|_| anyhow::anyhow!("decrypted machine key is not 32 bytes"))?;

        let ss_cipher = s.mix_dh(server_key, &peer_machine_key)?;
        let _ = s.decrypt_and_hash(&ss_cipher, &init[85..101])?;

        let server_eph = NoiseKeypair::generate();
        s.mix_hash(&server_eph.public);
        let _ = s.mix_dh(&server_eph, &eph_pub)?;
        let se_cipher = s.mix_dh(&server_eph, &peer_machine_key)?;
        let tag = s.encrypt_and_hash(&se_cipher, &[])?;

        let (c1, c2) = s.split()?;

        let mut resp = [0u8; RESPONSE_LEN];
        resp[0] = MSG_TYPE_RESPONSE;
        resp[1..3].copy_from_slice(&(RESPONSE_PAYLOAD_LEN as u16).to_be_bytes());
        resp[3..35].copy_from_slice(&server_eph.public);
        resp[35..51].copy_from_slice(&tag);

        io.write_all(&resp).await?;
        io.flush().await?;

        Ok(Self {
            inner: io,
            peer_machine_key,
            protocol_version: client_version,
            rx_cipher: c1,
            rx_nonce: 0,
            tx_cipher: c2,
            tx_nonce: 0,
            raw_rx: BytesMut::with_capacity(MAX_MESSAGE_SIZE),
            plaintext_rx: BytesMut::with_capacity(MAX_PLAINTEXT_SIZE),
            wire_tx: BytesMut::with_capacity(MAX_MESSAGE_SIZE),
        })
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for NoiseStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;

        loop {
            if !this.plaintext_rx.is_empty() {
                let to_copy = this.plaintext_rx.len().min(buf.remaining());
                buf.put_slice(&this.plaintext_rx.split_to(to_copy));
                return Poll::Ready(Ok(()));
            }

            if this.raw_rx.len() >= HEADER_LEN {
                let msg_type = this.raw_rx[0];
                let payload_len = u16::from_be_bytes([this.raw_rx[1], this.raw_rx[2]]) as usize;
                let total_len = HEADER_LEN + payload_len;

                if msg_type != MSG_TYPE_RECORD {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected noise record type: {msg_type}"),
                    )));
                }
                if total_len > MAX_MESSAGE_SIZE {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("noise record too large: {total_len}"),
                    )));
                }

                if this.raw_rx.len() >= total_len {
                    let frame = this.raw_rx.split_to(total_len);
                    let ciphertext = &frame[HEADER_LEN..];
                    if this.rx_nonce == u64::MAX {
                        return Poll::Ready(Err(io::Error::other("rx cipher exhausted")));
                    }
                    let nonce_bytes = make_nonce(this.rx_nonce);
                    this.rx_nonce += 1;

                    let pt = this
                        .rx_cipher
                        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "noise transport decryption failed",
                            )
                        })?;
                    this.plaintext_rx.extend_from_slice(&pt);
                    continue;
                }
            }

            let mut tmp = [0u8; MAX_MESSAGE_SIZE];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if this.raw_rx.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated noise frame",
                        )));
                    }
                    this.raw_rx.extend_from_slice(rbuf.filled());
                }
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for NoiseStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;

        while !this.wire_tx.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_tx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on noise transport",
                    )));
                }
                Poll::Ready(Ok(n)) => this.wire_tx.advance(n),
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.tx_nonce == u64::MAX {
            return Poll::Ready(Err(io::Error::other("tx cipher exhausted")));
        }

        let chunk_len = buf.len().min(MAX_PLAINTEXT_SIZE);
        let plaintext = &buf[..chunk_len];
        let nonce_bytes = make_nonce(this.tx_nonce);
        this.tx_nonce += 1;

        let ct = this
            .tx_cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| io::Error::other("noise transport encryption failed"))?;

        this.wire_tx.reserve(HEADER_LEN + ct.len());
        this.wire_tx.put_u8(MSG_TYPE_RECORD);
        this.wire_tx.put_u16(ct.len() as u16);
        this.wire_tx.put_slice(&ct);

        while !this.wire_tx.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_tx) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on noise transport",
                    )));
                }
                Poll::Ready(Ok(n)) => this.wire_tx.advance(n),
            }
        }

        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.wire_tx.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_tx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero during flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.wire_tx.advance(n),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
pub mod test_client {
    use super::*;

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
}
