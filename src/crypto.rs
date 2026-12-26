use anyhow::{Context, Result};
use rand::RngCore;
use std::path::Path;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone)]
pub struct NoiseKeypair {
    pub secret: [u8; 32],
    pub public: [u8; 32],
}

impl NoiseKeypair {
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        let static_secret = StaticSecret::from(secret);
        let public = PublicKey::from(&static_secret).to_bytes();
        Self { secret, public }
    }

    pub fn load_or_generate(path: &Path) -> Result<Self> {
        if path.exists() {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read noise key: {}", path.display()))?;
            let hex_str = raw.trim().trim_start_matches("privkey:");
            let bytes = hex::decode(hex_str).context("invalid hex noise private key")?;
            let secret: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("noise private key must be 32 bytes"))?;
            let static_secret = StaticSecret::from(secret);
            let public = PublicKey::from(&static_secret).to_bytes();
            return Ok(Self { secret, public });
        }

        let kp = Self::generate();
        std::fs::write(path, format!("privkey:{}\n", hex::encode(kp.secret)))
            .with_context(|| format!("failed to write noise key: {}", path.display()))?;
        Ok(kp)
    }

    pub fn public_key_hex(&self) -> String {
        format!("mkey:{}", hex::encode(self.public))
    }

    pub fn diffie_hellman(&self, peer_public: &[u8; 32]) -> [u8; 32] {
        let static_secret = StaticSecret::from(self.secret);
        static_secret
            .diffie_hellman(&PublicKey::from(*peer_public))
            .to_bytes()
    }
}
