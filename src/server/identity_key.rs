// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 IONOS SE
// Author: Roman Penyaev <r.peniaev@gmail.com>

use anyhow::{anyhow, Result};
use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_87_SIGNING};
use pem::{EncodeConfig, Pem};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Server identity key: a stable ML-DSA-87 (FIPS 204) signing keypair.
///
/// The public key is exposed via /public/info so operators can bake it into
/// the guest initrd.  The server uses the private key to sign artifacts
/// returned to the guest, allowing the guest to verify their origin without
/// a network round-trip.
pub struct IdentityKey {
    // key_pair is used by sign(); not yet called but will be in the renew response path
    #[allow(dead_code)]
    key_pair: PqdsaKeyPair,
    public_key_bytes: Vec<u8>,
}

impl IdentityKey {
    /// Load from disk if both files exist, otherwise generate a new keypair and persist it.
    ///
    /// Private key is stored as PKCS#8 DER (seed form) wrapped in a PEM "PRIVATE KEY" block.
    /// Public key is stored as raw 2592 bytes wrapped in a PEM "PUBLIC KEY" block
    /// (same non-standard PEM convention used by the ingestion key).
    pub fn load_or_create(priv_path: &Path, pub_path: &Path) -> Result<Self> {
        if priv_path.exists() && pub_path.exists() {
            let priv_pem = fs::read_to_string(priv_path)?;
            let priv_pem_parsed = pem::parse(priv_pem)?;
            if priv_pem_parsed.tag() != "PRIVATE KEY" {
                return Err(anyhow!("Invalid identity private key PEM tag"));
            }
            // Stored as PKCS#8 DER
            let key_pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, priv_pem_parsed.contents())
                .map_err(|e| {
                    anyhow!(
                        "Invalid identity private key {:?}: keys from before the \
                         ML-DSA-87 switch are not supported; remove {:?} and {:?} to \
                         generate new ones, then re-convert all images ({})",
                        priv_path,
                        priv_path,
                        pub_path,
                        e
                    )
                })?;
            let public_key_bytes = key_pair.public_key().as_ref().to_vec();
            Ok(IdentityKey {
                key_pair,
                public_key_bytes,
            })
        } else {
            let key_pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
                .map_err(|_| anyhow!("Failed to generate ML-DSA-87 key pair"))?;
            let pkcs8_doc = key_pair
                .to_pkcs8v1()
                .map_err(|_| anyhow!("Failed to serialize ML-DSA-87 private key"))?;
            let public_key_bytes = key_pair.public_key().as_ref().to_vec();

            // Persist private key
            if let Some(parent) = priv_path.parent() {
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
                }
            }
            let priv_pem = Pem::new("PRIVATE KEY", pkcs8_doc.as_ref().to_vec());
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

            // Persist public key
            let pub_pem = Pem::new("PUBLIC KEY", public_key_bytes.to_vec());
            let pub_pem_str = pem::encode_config(
                &pub_pem,
                EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
            );
            fs::write(pub_path, pub_pem_str)?;

            println!("==================================================");
            println!("SnpGuard identity keys generated at:");
            println!("  Private: {}", priv_path.display());
            println!("  Public:  {}", pub_path.display());
            println!("(This ML-DSA-87 keypair is used to sign artifacts sent to guests)");
            println!("==================================================");

            Ok(IdentityKey {
                key_pair,
                public_key_bytes,
            })
        }
    }

    /// Sign `message` with the ML-DSA-87 private key.  Returns a 4627-byte signature.
    #[allow(dead_code)]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let len = self
            .key_pair
            .sign(message, &mut sig)
            .map_err(|_| anyhow!("ML-DSA-87 signing failed"))?;
        sig.truncate(len);
        Ok(sig)
    }

    /// Return the public key as a PEM string (raw 2592 bytes, "PUBLIC KEY" tag).
    pub fn get_public_key_pem(&self) -> Result<String> {
        let pub_pem = Pem::new("PUBLIC KEY", self.public_key_bytes.to_vec());
        let s = pem::encode_config(
            &pub_pem,
            EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        );
        Ok(s)
    }

    /// Return the raw 2592-byte ML-DSA-87 public key.
    #[allow(dead_code)]
    pub fn get_public_key_bytes(&self) -> Vec<u8> {
        self.public_key_bytes.clone()
    }
}
