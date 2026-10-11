use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize as _, ZeroizeOnDrop};

#[derive(ZeroizeOnDrop)]
pub struct Identity([u8; 32]);

impl Identity {
    pub fn generate() -> Result<Self> {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(|_| anyhow::anyhow!("OS entropy unavailable"))?;
        Ok(Self(seed))
    }

    pub fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&self.0).verifying_key().as_bytes())
    }

    pub fn sign(&self, bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&self.0).sign(bytes).to_bytes())
    }

    pub fn enrollment_proof(&self, code: &str) -> String {
        self.sign(
            format!(
                "celetix:machine:enroll:v1\n{}\n{}",
                self.public_key(),
                digest(code.as_bytes())
            )
            .as_bytes(),
        )
    }
}

impl Serialize for Identity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut encoded = URL_SAFE_NO_PAD.encode(self.0);
        let result = serializer.serialize_str(&encoded);
        encoded.zeroize();
        result
    }
}

impl<'de> Deserialize<'de> for Identity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut value = String::deserialize(deserializer)?;
        let mut decoded: Result<Vec<u8>, D::Error> = URL_SAFE_NO_PAD
            .decode(&value)
            .map_err(|_| serde::de::Error::custom("invalid private key encoding"));
        value.zeroize();
        match &mut decoded {
            Ok(bytes) if bytes.len() == 32 => {
                let mut seed = [0; 32];
                seed.copy_from_slice(bytes);
                bytes.zeroize();
                Ok(Self(seed))
            }
            Ok(bytes) => {
                bytes.zeroize();
                Err(serde::de::Error::custom("invalid private key length"))
            }
            Err(_) => Err(serde::de::Error::custom("invalid private key encoding")),
        }
    }
}

pub fn digest(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
}

pub fn normalize_code(value: &str) -> Result<String> {
    let value = value.trim();
    let compact = if value.len() == 9 && value.as_bytes()[4] == b'-' {
        value.replace('-', "")
    } else {
        value.into()
    }
    .to_ascii_uppercase();
    if compact.len() != 8
        || !compact
            .bytes()
            .all(|byte| b"23456789ABCDEFGHJKMNPQRSTUVWXYZ".contains(&byte))
    {
        bail!("Invalid registration code.");
    }
    Ok(compact)
}
