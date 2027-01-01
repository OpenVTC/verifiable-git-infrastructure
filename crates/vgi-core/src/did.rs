//! DID-document key extraction.
//!
//! Signers are declared as DIDs; their signing keys are resolved from the
//! `assertionMethod` relationship of their DID documents at verification time,
//! so key rotation never requires touching the repository.

use std::collections::HashSet;

use serde_json::Value;

/// Multicodec prefix for an Ed25519 public key in `publicKeyMultibase`.
pub const ED25519_MULTICODEC_PREFIX: [u8; 2] = [0xED, 0x01];

/// Multicodec prefix for a P-256 public key in `publicKeyMultibase`
/// (`p256-pub`, `0x1200` as a varint), carried as a 33-byte compressed SEC1
/// point.
pub const P256_MULTICODEC_PREFIX: [u8; 2] = [0x80, 0x24];

/// The longest `publicKeyMultibase` that is decoded, in bytes of text.
///
/// The keys read here take under 300 characters in any multibase encoding, and
/// the longest key a DID document of this stack carries stays under this.
/// Anything longer is skipped, like any other key this module cannot read.
pub const MAX_MULTIKEY_CHARS: usize = 8192;

/// A signing key a DID document publishes, in the encoding the multicodec
/// names. Compared byte for byte against the key a signature embeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublishedKey {
    /// An Ed25519 public key.
    Ed25519([u8; 32]),
    /// A P-256 public key as a compressed SEC1 point.
    P256([u8; 33]),
}

impl PublishedKey {
    /// The raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(key) => key,
            Self::P256(key) => key,
        }
    }
}

impl From<[u8; 32]> for PublishedKey {
    fn from(key: [u8; 32]) -> Self {
        Self::Ed25519(key)
    }
}

/// The bytes of a `publicKeyMultibase`, multicodec prefix included, or `None`
/// when it is longer than [`MAX_MULTIKEY_CHARS`] or not multibase.
#[must_use]
pub fn decode_multikey(encoded: &str) -> Option<Vec<u8>> {
    if encoded.len() > MAX_MULTIKEY_CHARS {
        return None;
    }
    let (_base, bytes) = multibase::decode(encoded).ok()?;
    Some(bytes)
}

/// Extract the Ed25519 public keys a DID document authorizes for signing —
/// [`signing_keys_from_doc`] restricted to Ed25519, for the callers that sign
/// with an Ed25519 key.
pub fn ed25519_signing_keys_from_doc(doc: &Value) -> Vec<[u8; 32]> {
    signing_keys_from_doc(doc)
        .into_iter()
        .filter_map(|key| match key {
            PublishedKey::Ed25519(key) => Some(key),
            PublishedKey::P256(_) => None,
        })
        .collect()
}

/// Extract the public keys a DID document authorizes for signing: the methods
/// its `assertionMethod` relationship lists (`publicKeyMultibase`, multicodec
/// `0xED01` for Ed25519 or `0x1200` for compressed P-256).
///
/// A commit signature is an assertion made as the DID, so a key the document
/// merely *contains* is not enough: a key agreement, recovery or custodian key
/// listed in `verificationMethod` but not under `assertionMethod` was never
/// authorized to sign as the DID, and must not verify commits as it.
///
/// An entry is either a reference to one of the document's own
/// `verificationMethod`s — absolute (`did:…#key-0`) or relative (`#key-0`) —
/// or a method embedded in the relationship. A reference to a method the
/// document does not contain is not followed. A method whose `controller`
/// names a different DID is skipped: its key is someone else's to use.
pub fn signing_keys_from_doc(doc: &Value) -> Vec<PublishedKey> {
    let did = doc.get("id").and_then(Value::as_str).unwrap_or_default();
    let absolute = |id: &str| {
        if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        }
    };
    let own_key = |method: &Value| -> Option<PublishedKey> {
        if let Some(controller) = method.get("controller")
            && controller.as_str() != Some(did)
        {
            return None;
        }
        let encoded = method.get("publicKeyMultibase")?.as_str()?;
        let bytes = decode_multikey(encoded)?;
        if let Some(raw) = bytes.strip_prefix(&ED25519_MULTICODEC_PREFIX) {
            return <[u8; 32]>::try_from(raw).ok().map(PublishedKey::Ed25519);
        }
        let raw = bytes.strip_prefix(&P256_MULTICODEC_PREFIX)?;
        let point = <[u8; 33]>::try_from(raw).ok()?;
        matches!(point[0], 0x02 | 0x03).then_some(PublishedKey::P256(point))
    };
    let methods: Vec<(String, &Value)> = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|method| Some((absolute(method.get("id")?.as_str()?), method)))
        .collect();

    let mut keys: Vec<PublishedKey> = Vec::new();
    // Each method is read once, however often the relationship lists it.
    let mut read: HashSet<String> = HashSet::new();
    for entry in doc
        .get("assertionMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let key = match entry {
            Value::String(reference) => {
                let id = absolute(reference);
                if !read.insert(id.clone()) {
                    continue;
                }
                methods
                    .iter()
                    .find(|(method_id, _)| *method_id == id)
                    .and_then(|(_, method)| own_key(method))
            }
            embedded => own_key(embedded),
        };
        if let Some(key) = key
            && !keys.contains(&key)
        {
            keys.push(key);
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:example:signer";

    fn encoded(seed: u8) -> ([u8; 32], String) {
        let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes();
        let mut multicodec = ED25519_MULTICODEC_PREFIX.to_vec();
        multicodec.extend_from_slice(&public);
        (
            public,
            multibase::encode(multibase::Base::Base58Btc, &multicodec),
        )
    }

    #[test]
    fn assertion_method_keys_are_extracted() {
        let (public, key) = encoded(7);
        let doc = json!({
            "id": DID,
            "verificationMethod": [
                { "id": format!("{DID}#key-0"), "controller": DID, "publicKeyMultibase": key },
                { "id": format!("{DID}#key-x"), "publicKeyMultibase": "zInvalid!" },
                { "id": format!("{DID}#key-jwk") }
            ],
            "assertionMethod": [
                format!("{DID}#key-0"), format!("{DID}#key-x"), format!("{DID}#key-jwk")
            ]
        });
        assert_eq!(ed25519_signing_keys_from_doc(&doc), vec![public]);
    }

    #[test]
    fn relative_references_and_embedded_methods_count() {
        let (relative, relative_key) = encoded(1);
        let (embedded, embedded_key) = encoded(2);
        let doc = json!({
            "id": DID,
            "verificationMethod": [
                { "id": "#key-0", "controller": DID, "publicKeyMultibase": relative_key }
            ],
            "assertionMethod": [
                "#key-0",
                { "id": "#key-1", "controller": DID, "publicKeyMultibase": embedded_key }
            ]
        });
        assert_eq!(
            ed25519_signing_keys_from_doc(&doc),
            vec![relative, embedded]
        );
    }

    /// VGI-02: an Ed25519 key the document lists for some other purpose was
    /// never authorized to sign as the DID.
    #[test]
    fn a_key_not_listed_under_assertion_method_is_not_a_signing_key() {
        let (signing, signing_key) = encoded(1);
        let (_, other_key) = encoded(2);
        let doc = json!({
            "id": DID,
            "verificationMethod": [
                { "id": format!("{DID}#key-0"), "controller": DID, "publicKeyMultibase": signing_key },
                { "id": format!("{DID}#recovery"), "controller": DID, "publicKeyMultibase": other_key }
            ],
            "authentication": [format!("{DID}#recovery")],
            "capabilityInvocation": [format!("{DID}#recovery")],
            "assertionMethod": [format!("{DID}#key-0")]
        });
        assert_eq!(ed25519_signing_keys_from_doc(&doc), vec![signing]);
    }

    #[test]
    fn a_document_without_assertion_method_has_no_signing_keys() {
        let (_, key) = encoded(1);
        let doc = json!({
            "id": DID,
            "verificationMethod": [
                { "id": format!("{DID}#key-0"), "controller": DID, "publicKeyMultibase": key }
            ],
            "authentication": [format!("{DID}#key-0")]
        });
        assert!(ed25519_signing_keys_from_doc(&doc).is_empty());
    }

    #[test]
    fn a_method_controlled_by_another_did_is_skipped() {
        let (_, key) = encoded(1);
        let doc = json!({
            "id": DID,
            "verificationMethod": [{
                "id": format!("{DID}#key-0"),
                "controller": "did:example:someone-else",
                "publicKeyMultibase": key
            }],
            "assertionMethod": [
                format!("{DID}#key-0"),
                { "id": "#key-1", "controller": "did:example:someone-else", "publicKeyMultibase": key }
            ]
        });
        assert!(ed25519_signing_keys_from_doc(&doc).is_empty());
    }

    fn p256_encoded(prefix: u8) -> ([u8; 33], String) {
        let mut point = [0x5A; 33];
        point[0] = prefix;
        let mut multicodec = P256_MULTICODEC_PREFIX.to_vec();
        multicodec.extend_from_slice(&point);
        (
            point,
            multibase::encode(multibase::Base::Base58Btc, &multicodec),
        )
    }

    #[test]
    fn compressed_p256_keys_are_extracted_alongside_ed25519() {
        let (ed25519, ed25519_key) = encoded(1);
        let (p256, p256_key) = p256_encoded(0x03);
        let (_, uncompressed_tag) = p256_encoded(0x04);
        let doc = json!({
            "id": DID,
            "assertionMethod": [
                { "id": "#key-0", "controller": DID, "publicKeyMultibase": ed25519_key },
                { "id": "#key-1", "controller": DID, "publicKeyMultibase": p256_key },
                { "id": "#key-2", "controller": DID, "publicKeyMultibase": uncompressed_tag }
            ]
        });
        assert_eq!(
            signing_keys_from_doc(&doc),
            vec![PublishedKey::Ed25519(ed25519), PublishedKey::P256(p256)]
        );
        assert_eq!(ed25519_signing_keys_from_doc(&doc), vec![ed25519]);
    }

    #[test]
    fn a_reference_to_a_method_the_document_lacks_is_not_followed() {
        let doc = json!({ "id": DID, "assertionMethod": ["did:example:other#key-0"] });
        assert!(ed25519_signing_keys_from_doc(&doc).is_empty());
    }

    /// A readable value of `chars` characters (hex).
    fn hex_text(chars: usize) -> String {
        format!("f{}", "0".repeat(chars - 1))
    }

    #[test]
    fn a_key_is_decoded_up_to_the_length_limit() {
        // `f` is hex, two characters a byte, so its text has an odd length.
        assert!(decode_multikey(&hex_text(MAX_MULTIKEY_CHARS - 1)).is_some());
        // Base64url without padding (`u`) reaches the limit itself.
        let at_limit = format!("u{}", "A".repeat(MAX_MULTIKEY_CHARS - 1));
        assert_eq!(at_limit.len(), MAX_MULTIKEY_CHARS);
        assert!(decode_multikey(&at_limit).is_some());
        assert!(decode_multikey(&hex_text(MAX_MULTIKEY_CHARS + 1)).is_none());
    }

    #[test]
    fn a_key_over_the_length_limit_is_skipped_and_the_others_count() {
        let (public, key) = encoded(3);
        let doc = json!({
            "id": DID,
            "verificationMethod": [
                { "id": "#long", "controller": DID, "publicKeyMultibase": hex_text(MAX_MULTIKEY_CHARS + 1) },
                { "id": "#key-0", "controller": DID, "publicKeyMultibase": key }
            ],
            "assertionMethod": ["#long", "#key-0"]
        });
        assert_eq!(ed25519_signing_keys_from_doc(&doc), vec![public]);
    }

    #[test]
    fn a_method_listed_twice_counts_once() {
        let (public, key) = encoded(4);
        let doc = json!({
            "id": DID,
            "verificationMethod": [
                { "id": "#key-0", "controller": DID, "publicKeyMultibase": key }
            ],
            "assertionMethod": ["#key-0", format!("{DID}#key-0"), "#key-0"]
        });
        assert_eq!(ed25519_signing_keys_from_doc(&doc), vec![public]);
    }
}
