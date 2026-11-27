//! Server-to-server federation & cross-server identity primitives (`pock-fed-v1`).
//!
//! Pure, deterministic, zero-I/O encodings (newline-delimited canonical bytes,
//! matching `keylog.rs`), designed to be matched byte-for-byte by Go/TS servers
//! and Rust/WASM/Swift clients.

use crate::error::{CoreError, Result};
use crate::sign::{SignPublic, SignSecret};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn b64url_enc(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn b64url_dec(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| CoreError::Decode(e.to_string()))
}

/// Derives an unforgeable, domain-independent canonical server ID from an
/// Ed25519 verifying key: `"pock_srv_" + base64url(sha256("pock-server-id-v1\n" || pk))[..22]`.
pub fn server_id_from_pubkey(pk: &SignPublic) -> String {
    let mut h = Sha256::new();
    h.update(b"pock-server-id-v1\n");
    h.update(pk.as_bytes());
    let digest = h.finalize();
    let enc = b64url_enc(&digest);
    format!("pock_srv_{}", &enc[..22])
}

/// Self-signed public discovery document served at `/.well-known/pock-server.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerDocument {
    pub v: u8,
    pub server_id: String,
    pub sign_pubkey: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint_url: String,
    #[serde(default)]
    pub auth_providers: Vec<String>,
    pub issued_at: i64,
    pub sig: String,
}

pub fn canonical_server_doc_bytes(doc: &ServerDocument) -> Vec<u8> {
    let mut provs = doc.auth_providers.clone();
    provs.sort();
    format!(
        "pock-server-doc-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        doc.v,
        doc.server_id,
        doc.sign_pubkey,
        doc.display_name,
        doc.endpoint_url,
        provs.join(","),
        doc.issued_at,
    )
    .into_bytes()
}

pub fn sign_server_doc(
    sk: &SignSecret,
    display_name: &str,
    endpoint_url: &str,
    auth_providers: Vec<String>,
    issued_at: i64,
) -> ServerDocument {
    let pk = sk.public();
    let mut doc = ServerDocument {
        v: 1,
        server_id: server_id_from_pubkey(&pk),
        sign_pubkey: b64url_enc(pk.as_bytes()),
        display_name: display_name.to_string(),
        endpoint_url: endpoint_url.trim_end_matches('/').to_string(),
        auth_providers,
        issued_at,
        sig: String::new(),
    };
    let msg = canonical_server_doc_bytes(&doc);
    let sig = sk.sign(&msg);
    doc.sig = b64url_enc(&sig);
    doc
}

pub fn verify_server_doc(doc: &ServerDocument) -> Result<SignPublic> {
    if doc.v != 1 {
        return Err(CoreError::Decode("unsupported server doc version".into()));
    }
    let pk_bytes = b64url_dec(&doc.sign_pubkey)?;
    if pk_bytes.len() != 32 {
        return Err(CoreError::Decode("invalid server pubkey length".into()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&pk_bytes);
    let pk = SignPublic::from_bytes(arr);
    if server_id_from_pubkey(&pk) != doc.server_id {
        return Err(CoreError::Signature);
    }
    let sig_bytes = b64url_dec(&doc.sig)?;
    if sig_bytes.len() != 64 {
        return Err(CoreError::Signature);
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_bytes);
    let msg = canonical_server_doc_bytes(doc);
    pk.verify(&msg, &sig)?;
    Ok(pk)
}

/// Short-lived (e.g. 60s) Ed25519-signed Identity Assertion minted by Home Server A
/// and verified by Peer Server B during cross-server login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAssertion {
    pub v: u8,
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub handle: String,
    pub display_name: String,
    pub nonce: String,
    pub iat: i64,
    pub exp: i64,
    pub sig: String,
}

pub fn canonical_assertion_bytes(a: &IdentityAssertion) -> Vec<u8> {
    format!(
        "pock-fed-assert-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        a.v, a.iss, a.aud, a.sub, a.handle, a.display_name, a.nonce, a.iat, a.exp,
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn sign_assertion(
    sk: &SignSecret,
    aud: &str,
    sub: &str,
    handle: &str,
    display_name: &str,
    nonce: &str,
    iat: i64,
    exp: i64,
) -> IdentityAssertion {
    let iss = server_id_from_pubkey(&sk.public());
    let mut a = IdentityAssertion {
        v: 1,
        iss,
        aud: aud.to_string(),
        sub: sub.to_string(),
        handle: handle.to_string(),
        display_name: display_name.to_string(),
        nonce: nonce.to_string(),
        iat,
        exp,
        sig: String::new(),
    };
    let sig = sk.sign(&canonical_assertion_bytes(&a));
    a.sig = b64url_enc(&sig);
    a
}

pub fn verify_assertion(
    a: &IdentityAssertion,
    issuer_pk: &SignPublic,
    expected_aud: &str,
    now_unix: i64,
) -> Result<()> {
    if a.v != 1 {
        return Err(CoreError::Decode("unsupported assertion version".into()));
    }
    if a.iss != server_id_from_pubkey(issuer_pk) || a.aud != expected_aud {
        return Err(CoreError::Signature);
    }
    if now_unix > a.exp + 30 || now_unix + 60 < a.iat {
        return Err(CoreError::Decode("assertion expired or not yet valid".into()));
    }
    let sig_bytes = b64url_dec(&a.sig)?;
    if sig_bytes.len() != 64 {
        return Err(CoreError::Signature);
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_bytes);
    issuer_pk.verify(&canonical_assertion_bytes(a), &sig)
}

/// Home-server-signed certificate binding a user's Device Identity (Ed25519 + X-Wing KEM)
/// for end-to-end authenticated P2P transfers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificate {
    pub v: u8,
    pub iss: String,
    pub user_sub: String,
    pub handle: String,
    pub device_id: String,
    pub device_sign_pubkey: String,
    pub device_kem_pubkey: String,
    pub iat: i64,
    pub exp: i64,
    pub sig: String,
}

pub fn canonical_device_cert_bytes(c: &DeviceCertificate) -> Vec<u8> {
    format!(
        "pock-device-cert-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        c.v,
        c.iss,
        c.user_sub,
        c.handle,
        c.device_id,
        c.device_sign_pubkey,
        c.device_kem_pubkey,
        c.iat,
        c.exp,
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn sign_device_cert(
    server_sk: &SignSecret,
    user_sub: &str,
    handle: &str,
    device_id: &str,
    device_sign_pubkey: &str,
    device_kem_pubkey: &str,
    iat: i64,
    exp: i64,
) -> DeviceCertificate {
    let iss = server_id_from_pubkey(&server_sk.public());
    let mut c = DeviceCertificate {
        v: 1,
        iss,
        user_sub: user_sub.to_string(),
        handle: handle.to_string(),
        device_id: device_id.to_string(),
        device_sign_pubkey: device_sign_pubkey.to_string(),
        device_kem_pubkey: device_kem_pubkey.to_string(),
        iat,
        exp,
        sig: String::new(),
    };
    let sig = server_sk.sign(&canonical_device_cert_bytes(&c));
    c.sig = b64url_enc(&sig);
    c
}

pub fn verify_device_cert(
    c: &DeviceCertificate,
    issuer_pk: &SignPublic,
    now_unix: i64,
) -> Result<()> {
    if c.v != 1 || c.iss != server_id_from_pubkey(issuer_pk) {
        return Err(CoreError::Signature);
    }
    if now_unix > c.exp + 30 {
        return Err(CoreError::Decode("device certificate expired".into()));
    }
    let sig_bytes = b64url_dec(&c.sig)?;
    if sig_bytes.len() != 64 {
        return Err(CoreError::Signature);
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_bytes);
    issuer_pk.verify(&canonical_device_cert_bytes(c), &sig)
}

/// Canonical bytes for Ed25519-signed Server-to-Server HTTP requests (mutual backups, peer sync).
pub fn canonical_s2s_request_bytes(
    method: &str,
    path: &str,
    body_sha256_hex: &str,
    ts_unix: i64,
    nonce: &str,
) -> Vec<u8> {
    format!(
        "pock-s2s-v1\n{}\n{}\n{}\n{}\n{}",
        method.to_uppercase(),
        path,
        body_sha256_hex,
        ts_unix,
        nonce,
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_doc_and_assertion_roundtrip() {
        let sk_a = SignSecret::random();
        let sk_b = SignSecret::random();
        let doc_a = sign_server_doc(
            &sk_a,
            "Harrison Drive",
            "https://drive.harrison-lisa.com",
            vec!["local".into(), "federation".into()],
            1_700_000_000,
        );
        let pk_a = verify_server_doc(&doc_a).unwrap();
        assert_eq!(pk_a, sk_a.public());

        let srv_b = server_id_from_pubkey(&sk_b.public());
        let assertion = sign_assertion(
            &sk_a,
            &srv_b,
            "user-1",
            "harrison",
            "Harrison",
            "nonce-123",
            1_700_000_000,
            1_700_000_060,
        );
        verify_assertion(&assertion, &pk_a, &srv_b, 1_700_000_010).unwrap();
        assert!(verify_assertion(&assertion, &pk_a, "wrong-aud", 1_700_000_010).is_err());
        assert!(verify_assertion(&assertion, &pk_a, &srv_b, 1_700_000_200).is_err());
    }

    #[test]
    fn device_cert_roundtrip() {
        let srv = SignSecret::random();
        let cert = sign_device_cert(
            &srv,
            "user-1",
            "harrison",
            "dev-mac",
            "pk_sign",
            "pk_kem",
            1000,
            2000,
        );
        verify_device_cert(&cert, &srv.public(), 1500).unwrap();
        assert!(verify_device_cert(&cert, &srv.public(), 2500).is_err());
    }
}
