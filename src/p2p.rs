//! Post-quantum hybrid P2P transfer encryption (`pock-p2p-v1`) and zero-knowledge
//! mutual backup envelopes (`POCKBKP\x01`).
//!
//! Uses X-Wing (ML-KEM-768 + X25519) for forward-secret P2P session key exchange
//! and XChaCha20-Poly1305 with chunk-index domain separation for streaming transfers.

use crate::aead::{open_aad, seal_aad, AeadKey};
use crate::error::{CoreError, Result};
use crate::kdf::hkdf_sha256;
use crate::kem::{KemCiphertext, KemPublic, KemSecret};

const BACKUP_BLOB_MAGIC: &[u8; 8] = b"POCKBKP\x01";

/// Initiates a post-quantum P2P transfer session key to `recipient_kem_pub`.
/// Returns `(kem_ciphertext_bytes, session_aead_key)`.
pub fn p2p_initiate_session(
    recipient_kem_pub: &KemPublic,
    session_id: &str,
) -> (Vec<u8>, AeadKey) {
    let (ct, ss) = recipient_kem_pub.encapsulate();
    let ct_bytes = ct.as_bytes();
    let info = format!("pock/p2p-transfer/v1/{session_id}");
    let key_bytes = hkdf_sha256(&ss, &ct_bytes, info.as_bytes());
    (ct_bytes, AeadKey::from_bytes(key_bytes))
}

/// Accepts a post-quantum P2P transfer session from `kem_ciphertext_bytes`.
pub fn p2p_accept_session(
    recipient_kem_sec: &KemSecret,
    kem_ct: &[u8],
    session_id: &str,
) -> Result<AeadKey> {
    let ct = KemCiphertext::from_bytes(kem_ct)?;
    let ss = recipient_kem_sec.decapsulate(&ct);
    let info = format!("pock/p2p-transfer/v1/{session_id}");
    let key_bytes = hkdf_sha256(&ss, kem_ct, info.as_bytes());
    Ok(AeadKey::from_bytes(key_bytes))
}

fn chunk_aad(session_id: &str, chunk_index: u64, is_final: bool) -> Vec<u8> {
    format!(
        "pock-p2p-chunk-v1\n{session_id}\n{chunk_index}\n{}",
        if is_final { 1 } else { 0 }
    )
    .into_bytes()
}

/// Encrypts one chunk of a P2P transfer stream with chunk-index & finality AAD binding.
pub fn p2p_seal_chunk(
    session_key: &AeadKey,
    session_id: &str,
    chunk_index: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Vec<u8> {
    let aad = chunk_aad(session_id, chunk_index, is_final);
    seal_aad(session_key, plaintext, &aad)
}

/// Decrypts and authenticates one chunk of a P2P transfer stream.
pub fn p2p_open_chunk(
    session_key: &AeadKey,
    session_id: &str,
    chunk_index: u64,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let aad = chunk_aad(session_id, chunk_index, is_final);
    open_aad(session_key, ciphertext, &aad)
}

/// Seals a file into a zero-knowledge mutual backup blob (`POCKBKP\x01`) bound to
/// `(owner_server_id, rel_path)` so a peer server storing the blob cannot read or swap files.
pub fn seal_mutual_backup_blob(
    backup_key: &AeadKey,
    owner_server_id: &str,
    rel_path: &str,
    plaintext: &[u8],
) -> Vec<u8> {
    let aad = format!("pock-mutual-backup-v1\n{owner_server_id}\n{rel_path}").into_bytes();
    let ct = seal_aad(backup_key, plaintext, &aad);
    let mut out = Vec::with_capacity(BACKUP_BLOB_MAGIC.len() + ct.len());
    out.extend_from_slice(BACKUP_BLOB_MAGIC);
    out.extend_from_slice(&ct);
    out
}

/// Opens and authenticates a zero-knowledge mutual backup blob (`POCKBKP\x01`).
pub fn open_mutual_backup_blob(
    backup_key: &AeadKey,
    owner_server_id: &str,
    rel_path: &str,
    blob: &[u8],
) -> Result<Vec<u8>> {
    if blob.len() < BACKUP_BLOB_MAGIC.len() + 24 + 16 || &blob[..8] != BACKUP_BLOB_MAGIC {
        return Err(CoreError::Decode("not a POCKBKP v1 blob".into()));
    }
    let aad = format!("pock-mutual-backup-v1\n{owner_server_id}\n{rel_path}").into_bytes();
    open_aad(backup_key, &blob[8..], &aad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn p2p_xwing_chunk_stream_roundtrip() {
        let receiver = Identity::generate();
        let (ct, sender_key) = p2p_initiate_session(&receiver.public().kem, "sess-42");
        let recv_key = p2p_accept_session(&receiver.kem, &ct, "sess-42").unwrap();

        let enc0 = p2p_seal_chunk(&sender_key, "sess-42", 0, false, b"hello ");
        let enc1 = p2p_seal_chunk(&sender_key, "sess-42", 1, true, b"p2p world!");

        assert_eq!(p2p_open_chunk(&recv_key, "sess-42", 0, false, &enc0).unwrap(), b"hello ");
        assert_eq!(p2p_open_chunk(&recv_key, "sess-42", 1, true, &enc1).unwrap(), b"p2p world!");
        // Reordering chunk 1 into slot 0 must fail AAD check
        assert!(p2p_open_chunk(&recv_key, "sess-42", 0, false, &enc1).is_err());
    }

    #[test]
    fn mutual_backup_blob_roundtrip() {
        let key = AeadKey::from_bytes([7u8; 32]);
        let blob = seal_mutual_backup_blob(&key, "pock_srv_abc", "shanties/lyrics.md", b"yo ho ho");
        let plain = open_mutual_backup_blob(&key, "pock_srv_abc", "shanties/lyrics.md", &blob).unwrap();
        assert_eq!(plain, b"yo ho ho");
        // Swapping rel_path must fail AAD check
        assert!(open_mutual_backup_blob(&key, "pock_srv_abc", "other.md", &blob).is_err());
    }
}
