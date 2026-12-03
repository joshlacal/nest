//! Keeps a queued chat preview unreadable at rest.
//!
//! A Bluesky direct-message push waits in `push_event_queue` between the
//! poller and the delivery worker. The preview in that row is encrypted with
//! a key that this process makes at start and holds only in memory, so the
//! database, its write-ahead log and its backups never contain message text.
//!
//! The price is deliberate: a restart, or a worker in another process, cannot
//! open the preview, and that push is delivered as "Sent you a message".
//!
//! Sealed form: base64(nonce_12 || ciphertext || tag_16), AES-256-GCM. The
//! recipient and message id are bound as associated data, so a preview copied
//! into another row does not open.

use std::sync::LazyLock;

use aes_gcm::{
    aead::{rand_core::RngCore, Aead, KeyInit, OsRng, Payload},
    Aes256Gcm, Nonce,
};
use base64::Engine;

const NONCE_LEN: usize = 12;

/// The JSON key the sealed preview is stored under in `event_record_json`.
pub const SEALED_TEXT_KEY: &str = "sealedText";

static CIPHER: LazyLock<Aes256Gcm> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let cipher = Aes256Gcm::new((&key).into());
    key.fill(0);
    cipher
});

fn associated_data(recipient_did: &str, message_id: &str) -> Vec<u8> {
    // Length-prefixed so two different pairs never share an encoding.
    let mut data = Vec::with_capacity(recipient_did.len() + message_id.len() + 16);
    data.extend_from_slice(&(recipient_did.len() as u64).to_be_bytes());
    data.extend_from_slice(recipient_did.as_bytes());
    data.extend_from_slice(message_id.as_bytes());
    data
}

/// Seal a preview for the queue row of `recipient_did` / `message_id`.
/// Returns `None` for empty text or if encryption fails; the push then simply
/// carries no preview.
pub fn seal(text: &str, recipient_did: &str, message_id: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let aad = associated_data(recipient_did, message_id);
    let ciphertext = CIPHER
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: text.as_bytes(),
                aad: &aad,
            },
        )
        .ok()?;
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&ciphertext);
    Some(base64::engine::general_purpose::STANDARD.encode(sealed))
}

/// Open a preview sealed by this process for the same row. `None` when it was
/// sealed before a restart, by another process, for another row, or is
/// malformed.
pub fn open(sealed: &str, recipient_did: &str, message_id: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(sealed)
        .ok()?;
    if bytes.len() <= NONCE_LEN {
        return None;
    }
    let (nonce, ciphertext) = bytes.split_at(NONCE_LEN);
    let aad = associated_data(recipient_did, message_id);
    let plain = CIPHER
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .ok()?;
    String::from_utf8(plain).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_preview_opens_only_for_its_own_row() {
        let sealed = seal("see you at six", "did:plc:a", "m1").unwrap();
        assert!(!sealed.contains("see you"));
        assert_eq!(
            open(&sealed, "did:plc:a", "m1").as_deref(),
            Some("see you at six")
        );
        assert_eq!(open(&sealed, "did:plc:b", "m1"), None);
        assert_eq!(open(&sealed, "did:plc:a", "m2"), None);
    }

    #[test]
    fn empty_text_is_not_sealed_and_garbage_does_not_open() {
        assert_eq!(seal("", "did:plc:a", "m1"), None);
        assert_eq!(open("", "did:plc:a", "m1"), None);
        assert_eq!(open("not base64!", "did:plc:a", "m1"), None);
        assert_eq!(open("AAAA", "did:plc:a", "m1"), None);
    }

    #[test]
    fn the_same_text_seals_differently_each_time() {
        let first = seal("hello", "did:plc:a", "m1").unwrap();
        let second = seal("hello", "did:plc:a", "m1").unwrap();
        assert_ne!(first, second);
    }
}
