// SPDX-License-Identifier: Apache-2.0

//! Launch authentication parsing, EdDSA Sandbox JWT verification,
//! provisioning evidence digests, and ephemeral TLS 1.3 (ALPN h2) server certs.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair, SanType,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Mirror of `openshell_core::jwt::SandboxLaunchAuthentication`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxLaunchAuthentication {
    pub supervisor: serde_json::Value,
    pub gateway_id: String,
    pub verification_keys: Vec<VerificationKeyRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationKeyRecord {
    pub key_id: String,
    pub public_key_pem: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SupervisorAuthBundleMeta {
    pub session_id: String,
    pub runtime_generation: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VerifiedSandboxClaims {
    pub sub: String,
    #[serde(default)]
    pub exp: u64,
    pub sandbox_id: String,
    pub runtime_generation: String,
    pub component: String,
}

/// Compute OpenShell's `ProvisioningEvidence.evidence_digest`:
/// `hex_lower(SHA256(u64_be(len(generation)) || generation || native_evidence))`.
pub fn compute_provisioning_evidence_digest(generation: &str, native_evidence: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update((generation.len() as u64).to_be_bytes());
    hasher.update(generation.as_bytes());
    hasher.update(native_evidence);
    hex::encode(hasher.finalize())
}

/// Verify an EdDSA `openshell-sandbox-session+jwt` bearer token against the
/// provisioned gateway verification keys.
pub fn verify_sandbox_jwt(
    token: &str,
    expected_gateway_id: &str,
    expected_sandbox_id: &str,
    expected_generation: &str,
    keys: &[VerificationKeyRecord],
) -> Result<VerifiedSandboxClaims> {
    let header = decode_header(token).context("invalid JWT header")?;
    if header.alg != Algorithm::EdDSA {
        bail!("unexpected JWT algorithm: {:?}", header.alg);
    }
    if header.typ.as_deref() != Some("openshell-sandbox-session+jwt") {
        bail!("unexpected JWT typ: {:?}", header.typ);
    }

    let candidate_keys: Vec<&VerificationKeyRecord> = match header.kid.as_deref() {
        Some(kid) => keys.iter().filter(|k| k.key_id == kid).collect(),
        None => keys.iter().collect(),
    };
    if candidate_keys.is_empty() {
        bail!("no matching verification key for kid={:?}", header.kid);
    }

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_audience(&["openshell-sandbox"]);
    validation.set_issuer(&[format!("openshell-gateway:{expected_gateway_id}")]);
    validation.validate_exp = false; // OpenShell uses exp=0 for non-expiring tokens.
    validation.required_spec_claims.clear();

    let mut last_err = None;
    for key in candidate_keys {
        let decoding_key = match DecodingKey::from_ed_pem(&key.public_key_pem) {
            Ok(k) => k,
            Err(e) => {
                last_err = Some(anyhow::anyhow!("invalid ed25519 PEM: {e}"));
                continue;
            }
        };
        match decode::<VerifiedSandboxClaims>(token, &decoding_key, &validation) {
            Ok(data) => {
                let claims = data.claims;
                if claims.exp != 0 {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    if now >= claims.exp {
                        bail!("sandbox JWT expired");
                    }
                }
                let expected_sub = format!("spiffe://openshell/sandbox/{expected_sandbox_id}");
                if claims.sub != expected_sub {
                    bail!("sandbox JWT sub mismatch: {}", claims.sub);
                }
                if claims.sandbox_id != expected_sandbox_id {
                    bail!("sandbox JWT sandbox_id mismatch: {}", claims.sandbox_id);
                }
                if claims.runtime_generation != expected_generation {
                    bail!(
                        "sandbox JWT generation mismatch: {}",
                        claims.runtime_generation
                    );
                }
                if claims.component != "openshell-supervisor" {
                    bail!("sandbox JWT component mismatch: {}", claims.component);
                }
                return Ok(claims);
            }
            Err(e) => {
                last_err = Some(anyhow::anyhow!("JWT verification failed: {e}"));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("JWT verification failed")))
}

/// Ephemeral TLS 1.3 (ALPN h2) server credentials + trust anchor PEM.
pub struct EphemeralTlsBundle {
    pub server_name: String,
    pub ca_cert_pem: String,
    pub server_config: Arc<ServerConfig>,
}

impl EphemeralTlsBundle {
    pub fn generate(server_name: &str) -> Result<Self> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // 1. Ephemeral CA
        let ca_key = KeyPair::generate().context("generate CA keypair")?;
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "openshell-deltabox-ephemeral-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).context("self-sign CA")?;
        let ca_cert_pem = ca_cert.pem();
        let ca_issuer = Issuer::new(ca_params, ca_key);

        // 2. Server leaf cert signed by the CA
        let server_key = KeyPair::generate().context("generate server keypair")?;
        let mut server_params = CertificateParams::new(vec![server_name.to_string()])
            .context("build server cert params")?;
        server_params.is_ca = IsCa::NoCa;
        server_params.subject_alt_names = vec![SanType::DnsName(
            server_name.try_into().context("invalid DNS server name")?,
        )];
        let server_cert = server_params
            .signed_by(&server_key, &ca_issuer)
            .context("sign server cert")?;

        let cert_chain = vec![
            CertificateDer::from_pem_slice(server_cert.pem().as_bytes())
                .context("parse server cert DER")?,
            CertificateDer::from_pem_slice(ca_cert_pem.as_bytes()).context("parse CA cert DER")?,
        ];
        let key_der = PrivateKeyDer::from_pem_slice(server_key.serialize_pem().as_bytes())
            .context("parse server key DER")?;

        let mut server_config = ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("select TLS 1.3")?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .context("build rustls ServerConfig")?;
        server_config.alpn_protocols = vec![b"h2".to_vec()];

        Ok(Self {
            server_name: server_name.to_string(),
            ca_cert_pem,
            server_config: Arc::new(server_config),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provisioning_evidence_digest_matches_contract_format() {
        let digest = compute_provisioning_evidence_digest("gen-1", b"seatbelt-v1");
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        // Deterministic across calls and sensitive to generation.
        assert_eq!(
            digest,
            compute_provisioning_evidence_digest("gen-1", b"seatbelt-v1")
        );
        assert_ne!(
            digest,
            compute_provisioning_evidence_digest("gen-2", b"seatbelt-v1")
        );
    }

    #[test]
    fn ephemeral_tls_bundle_generates_tls13_h2_config() {
        let bundle = EphemeralTlsBundle::generate("openshell-deltabox.local").unwrap();
        assert!(bundle.ca_cert_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(bundle.server_config.alpn_protocols, vec![b"h2".to_vec()]);
    }
}
