// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 IONOS SE
// Author: Roman Penyaev <r.peniaev@gmail.com>

use anyhow::{anyhow, Result};
use hpke::{
    aead::AesGcm256,
    kdf::HkdfSha256,
    kem::{Kem, XWing},
    Deserializable, OpModeR, OpModeS, Serializable,
};
use pem::{EncodeConfig, Pem};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Server ingestion keypair: X-Wing (X25519 + ML-KEM-768) HPKE keys used to
/// encrypt the unsealing, ID and Auth private keys at rest and in transit.
pub struct IngestionKeys {
    pub private_key: <XWing as Kem>::PrivateKey,
    pub public_key: <XWing as Kem>::PublicKey,
}

impl IngestionKeys {
    pub fn load_or_create(priv_path: &Path, pub_path: &Path) -> Result<Self> {
        if priv_path.exists() && pub_path.exists() {
            // Load existing keys (non-standard PEM format - raw keys wrapped in PEM:
            // 32-byte X-Wing seed for the private key, 1216 bytes for the public key)
            let priv_pem = fs::read_to_string(priv_path)?;
            let pub_pem = fs::read_to_string(pub_path)?;

            let priv_pem_parsed = pem::parse(priv_pem)?;
            let pub_pem_parsed = pem::parse(pub_pem)?;

            if priv_pem_parsed.tag() != "PRIVATE KEY" {
                return Err(anyhow!("Invalid private key PEM tag"));
            }
            if pub_pem_parsed.tag() != "PUBLIC KEY" {
                return Err(anyhow!("Invalid public key PEM tag"));
            }

            let public_key = <XWing as Kem>::PublicKey::from_bytes(pub_pem_parsed.contents())
                .map_err(|e| {
                    anyhow!(
                        "Invalid ingestion public key {:?}: keys from before the \
                         X-Wing switch are not supported; remove {:?} and {:?} to \
                         generate new ones, then re-register all images ({})",
                        pub_path,
                        priv_path,
                        pub_path,
                        e
                    )
                })?;
            let private_key = <XWing as Kem>::PrivateKey::from_bytes(priv_pem_parsed.contents())
                .map_err(|e| anyhow!("Failed to create private key: {}", e))?;

            Ok(IngestionKeys {
                private_key,
                public_key,
            })
        } else {
            // Generate new keys
            let (private_key, public_key) = <XWing as Kem>::gen_keypair();
            let private_bytes = private_key.to_bytes();
            let public_bytes = public_key.to_bytes();

            // Ensure parent directory exists
            if let Some(parent) = priv_path.parent() {
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
                }
            }

            // Save private key
            // Note: This is NOT standard PKCS#8 format. It's a simple PEM wrapper around raw bytes.
            // Standard tools like openssl may not recognize this format.
            let priv_pem = Pem::new("PRIVATE KEY", private_bytes.to_vec());
            let priv_pem_str = pem::encode_config(
                &priv_pem,
                EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
            );
            let mut file = fs::File::create(priv_path)?;
            file.write_all(priv_pem_str.as_bytes())?;
            file.sync_all()?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(priv_path, fs::Permissions::from_mode(0o400))?;
            }

            println!("Ingestion private key saved: {:?}", priv_path);

            // Save public key
            // Note: This is NOT standard PKCS#8 format. It's a simple PEM wrapper around raw bytes.
            // Standard tools like openssl may not recognize this format.
            let pub_pem = Pem::new("PUBLIC KEY", public_bytes.to_vec());
            let pub_pem_str = pem::encode_config(
                &pub_pem,
                EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
            );
            fs::write(pub_path, pub_pem_str)?;

            println!("Ingestion public key saved: {:?}", pub_path);

            println!("==================================================");
            println!("SnpGuard ingestion keys generated at:");
            println!("  Private: {}", priv_path.display());
            println!("  Public:  {}", pub_path.display());
            println!("(These keys are used for encrypting unsealing private keys)");
            println!("==================================================");

            Ok(IngestionKeys {
                private_key,
                public_key,
            })
        }
    }

    pub fn get_public_key_pem(&self) -> Result<String> {
        let public_bytes = self.public_key.to_bytes();
        // Note: This is NOT standard PKCS#8 format. It's a simple PEM wrapper around raw bytes.
        let pub_pem = Pem::new("PUBLIC KEY", public_bytes.to_vec());
        let pub_pem_str = pem::encode_config(
            &pub_pem,
            EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        );
        Ok(pub_pem_str)
    }

    #[allow(dead_code)]
    pub fn get_public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_bytes().to_vec()
    }

    #[allow(dead_code)]
    pub fn get_private_key_bytes(&self) -> [u8; 32] {
        self.private_key.to_bytes().into()
    }

    /// Encrypt plaintext using HPKE with the ingestion public key
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let (encapped_key, mut sender_ctx) = hpke::setup_sender::<AesGcm256, HkdfSha256, XWing>(
            &OpModeS::Base,
            &self.public_key,
            &[],
        )
        .map_err(|e| anyhow!("HPKE setup failed: {}", e))?;

        let ciphertext = sender_ctx
            .seal(plaintext, &[])
            .map_err(|e| anyhow!("HPKE seal failed: {}", e))?;

        let encapped_bytes = encapped_key.to_bytes();
        let mut db_blob = Vec::with_capacity(encapped_bytes.len() + ciphertext.len());
        db_blob.extend_from_slice(&encapped_bytes);
        db_blob.extend_from_slice(&ciphertext);

        Ok(db_blob)
    }

    /// Decrypt ciphertext using HPKE with the ingestion private key
    pub fn decrypt(&self, db_blob: &[u8]) -> Result<Vec<u8>> {
        let enc_len = <<XWing as Kem>::EncappedKey as Serializable>::size();
        if db_blob.len() < enc_len {
            return Err(anyhow!("Blob too short"));
        }

        let (encapped_bytes, ciphertext) = db_blob.split_at(enc_len);

        let encapped_key = <XWing as Kem>::EncappedKey::from_bytes(encapped_bytes)
            .map_err(|e| anyhow!("Failed to create encapped key: {}", e))?;

        let mut receiver_ctx = hpke::setup_receiver::<AesGcm256, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.private_key,
            &encapped_key,
            &[],
        )
        .map_err(|e| anyhow!("HPKE setup receiver failed: {}", e))?;

        let plaintext = receiver_ctx
            .open(ciphertext, &[])
            .map_err(|e| anyhow!("HPKE open failed: {}", e))?;

        Ok(plaintext)
    }
}

/// Encrypt plaintext using a public key (for client-side encryption)
pub fn encrypt_with_public_key(public_key_pem: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    // Parse non-standard PEM format - raw 1216-byte X-Wing key wrapped in PEM
    let pub_pem_parsed = pem::parse(public_key_pem)?;
    if pub_pem_parsed.tag() != "PUBLIC KEY" {
        return Err(anyhow!("Invalid public key PEM tag"));
    }

    let server_pub = <XWing as Kem>::PublicKey::from_bytes(pub_pem_parsed.contents())
        .map_err(|e| anyhow!("Invalid X-Wing public key: {}", e))?;

    let (encapped_key, mut sender_ctx) =
        hpke::setup_sender::<AesGcm256, HkdfSha256, XWing>(&OpModeS::Base, &server_pub, &[])
            .map_err(|e| anyhow!("HPKE setup failed: {}", e))?;

    let ciphertext = sender_ctx
        .seal(plaintext, &[])
        .map_err(|e| anyhow!("HPKE seal failed: {}", e))?;

    let encapped_bytes = encapped_key.to_bytes();
    let mut db_blob = Vec::with_capacity(encapped_bytes.len() + ciphertext.len());
    db_blob.extend_from_slice(&encapped_bytes);
    db_blob.extend_from_slice(&ciphertext);

    Ok(db_blob)
}
