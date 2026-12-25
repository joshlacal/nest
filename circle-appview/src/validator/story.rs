//! Validation of `blue.catbird.circle.story`: one sealed picture from the Circle's
//! owner. The record is signed, so every object in it is closed. Sizes follow
//! `catbird-mls` (`src/circles/story.rs`).
//!
//! A story that has already ended is accepted: it is never listed, and refusing
//! it would only make a late sync lose track of the repo.

use base64::Engine;
use serde_json::Value;

use super::encrypted::{check_circle_id, malformed, only_fields, precheck_recipients, BLOB_FIELDS};
use super::{
    created_at_utc, lexicons, InvalidRecord, RecordCandidate, ValidatedRecord, ValidationPolicy,
};
use crate::story_halves::{parse_time, MAX_LIFETIME_MS};

const RECORD_FIELDS: [&str; 6] = [
    "$type",
    "circleId",
    "createdAt",
    "expiresAt",
    "sealed",
    "picture",
];
const SEALED_FIELDS: [&str; 5] = [
    "authorEpoch",
    "serviceHalfCommitment",
    "recipients",
    "ciphertext",
    "sig",
];
const EPOCH_FIELDS: [&str; 10] = [
    "epochNumber",
    "authPubkey",
    "encryptionPubkey",
    "signingPubkey",
    "membersHash",
    "previousEpochHead",
    "epochHead",
    "selfSig",
    "prevSig",
    "attestation",
];
const MAX_CIPHERTEXT: usize = 16 * 1024;
/// X25519 key and ML-KEM-768 encapsulation key.
const ENCRYPTION_KEY_LEN: usize = 32 + 1184;
const MAX_PICTURE_BYTES: u64 = 20_000_000;

pub(super) fn validate_story_record(
    candidate: &RecordCandidate,
    policy: &ValidationPolicy,
    norm_value: Value,
) -> Result<ValidatedRecord, InvalidRecord> {
    if !policy.is_encrypted_space() {
        return Err(InvalidRecord::EncryptedInPlaintextSpace);
    }
    if !policy.is_owner(&candidate.author_did) {
        return Err(InvalidRecord::StoryAuthor);
    }
    if petrel_core::Tid::parse(&candidate.rkey).is_err() {
        return Err(malformed("story record key must be a TID"));
    }
    let record = &candidate.value;
    only_fields(record, &RECORD_FIELDS, "story")?;
    check_circle_id(candidate, policy)?;

    let time = |name: &str| {
        record
            .get(name)
            .and_then(Value::as_str)
            .and_then(|text| Some((text, parse_time(text)?)))
            .ok_or_else(|| malformed(format!("story {name} must be UTC with milliseconds")))
    };
    let (created_at, starts) = time("createdAt")?;
    let (_, ends) = time("expiresAt")?;
    let lifetime = ends.timestamp_millis() - starts.timestamp_millis();
    if !(1..=MAX_LIFETIME_MS).contains(&lifetime) {
        return Err(malformed("story must end within a day of its start"));
    }

    check_sealed(
        record
            .get("sealed")
            .ok_or_else(|| malformed("story has no sealed object"))?,
    )?;
    check_picture(
        record
            .get("picture")
            .ok_or_else(|| malformed("story has no picture"))?,
    )?;
    lexicons::validate_record(&candidate.collection, &norm_value)?;

    let created_at = petrel_core::Datetime::parse(created_at)
        .map_err(|_| malformed("story createdAt is invalid"))?;
    Ok(ValidatedRecord {
        uri: candidate.uri.clone(),
        author_did: candidate.author_did.clone(),
        collection: candidate.collection.clone(),
        rkey: candidate.rkey.clone(),
        record_json: candidate.value.clone(),
        created_at: created_at_utc(&created_at)?,
        parent_uri: None,
        root_uri: None,
        post_uri: None,
        key_version: None,
    })
}

fn check_sealed(sealed: &Value) -> Result<(), InvalidRecord> {
    only_fields(sealed, &SEALED_FIELDS, "sealed")?;
    if !sealed.get("recipients").is_some_and(Value::is_array) {
        return Err(malformed("sealed recipients must be a list"));
    }
    precheck_recipients(sealed)?;
    fixed_bytes(sealed, "serviceHalfCommitment", 32)?;
    fixed_bytes(sealed, "sig", 64)?;
    let ciphertext = bytes(sealed, "ciphertext")?;
    if !(1..=MAX_CIPHERTEXT).contains(&ciphertext) {
        return Err(InvalidRecord::BadByteLength {
            field: "ciphertext",
            got: ciphertext,
        });
    }

    let epoch = sealed
        .get("authorEpoch")
        .ok_or_else(|| malformed("sealed has no authorEpoch"))?;
    only_fields(epoch, &EPOCH_FIELDS, "authorEpoch")?;
    if epoch.get("epochNumber").and_then(Value::as_u64).is_none() {
        return Err(malformed("authorEpoch epochNumber must be a number"));
    }
    for (field, len) in [
        ("authPubkey", 32),
        ("encryptionPubkey", ENCRYPTION_KEY_LEN),
        ("signingPubkey", 32),
        ("membersHash", 32),
        ("epochHead", 32),
        ("selfSig", 64),
    ] {
        fixed_bytes(epoch, field, len)?;
    }
    for (field, len) in [("previousEpochHead", 32), ("prevSig", 64)] {
        if epoch.get(field).is_some() {
            fixed_bytes(epoch, field, len)?;
        }
    }
    let attestation = epoch
        .get("attestation")
        .ok_or_else(|| malformed("authorEpoch has no attestation"))?;
    only_fields(attestation, &["transportPubkey", "sig"], "attestation")?;
    fixed_bytes(attestation, "transportPubkey", 32)?;
    fixed_bytes(attestation, "sig", 64)
}

/// The decoded length of the `{"$bytes": ..}` object at `field`.
fn bytes(object: &Value, field: &str) -> Result<usize, InvalidRecord> {
    let bad = || malformed(format!("{field} must be a $bytes object"));
    let value = object.get(field).ok_or_else(bad)?;
    only_fields(value, &["$bytes"], field)?;
    let encoded = value
        .get("$bytes")
        .and_then(Value::as_str)
        .ok_or_else(bad)?;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(encoded.trim_end_matches('='))
        .map(|decoded| decoded.len())
        .map_err(|_| bad())
}

fn fixed_bytes(object: &Value, field: &'static str, len: usize) -> Result<(), InvalidRecord> {
    match bytes(object, field)? {
        got if got == len => Ok(()),
        got => Err(InvalidRecord::BadByteLength { field, got }),
    }
}

/// The picture is ciphertext. Any MIME type is taken, since some servers guess
/// one from the bytes and the reference must stay as the upload answered it.
fn check_picture(picture: &Value) -> Result<(), InvalidRecord> {
    only_fields(picture, &BLOB_FIELDS, "picture")?;
    let link = picture.get("ref");
    if let Some(link) = link {
        only_fields(link, &["$link"], "picture ref")?;
    }
    let size = picture.get("size").and_then(Value::as_u64);
    let complete = picture.get("$type").and_then(Value::as_str) == Some("blob")
        && link
            .and_then(|l| l.get("$link"))
            .is_some_and(Value::is_string)
        && picture.get("mimeType").is_some_and(Value::is_string)
        && size.is_some_and(|size| (1..=MAX_PICTURE_BYTES).contains(&size));
    if complete {
        Ok(())
    } else {
        Err(malformed(
            "story picture must be a blob of at most 20000000 bytes",
        ))
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use base64::Engine;
    use serde_json::{json, Value};

    use crate::validator::{validate_record, InvalidRecord, RecordCandidate, ValidationPolicy};

    const OWNER: &str = "did:plc:owner";
    const MEMBER: &str = "did:plc:member";
    const SPACE: &str = "at:space/did:plc:owner/blue.catbird.circle.encrypted/c1";
    const STORY: &str = "blue.catbird.circle.story";
    const CIRCLE: &str = "3jzfcijpj2z2a";
    const BLOB_CID: &str = "bafkreihuhrvkw25tq7bote4itvajpmwnz6zeswnrntz6gb4fa4x4mtntvm";

    fn b64(n: usize) -> Value {
        json!({"$bytes": STANDARD_NO_PAD.encode(vec![2u8; n])})
    }

    fn story() -> Value {
        json!({
            "$type": STORY,
            "circleId": CIRCLE,
            "createdAt": "2026-12-24T12:00:00.000Z",
            "expiresAt": "2026-12-25T12:00:00.000Z",
            "sealed": {
                "authorEpoch": {
                    "epochNumber": 3,
                    "authPubkey": b64(32),
                    "encryptionPubkey": b64(1216),
                    "signingPubkey": b64(32),
                    "membersHash": b64(32),
                    "previousEpochHead": b64(32),
                    "epochHead": b64(32),
                    "selfSig": b64(64),
                    "prevSig": b64(64),
                    "attestation": {"transportPubkey": b64(32), "sig": b64(64)},
                },
                "serviceHalfCommitment": b64(32),
                "recipients": vec![b64(1169); 8],
                "ciphertext": b64(16384),
                "sig": b64(64),
            },
            "picture": {
                "$type": "blob",
                "ref": {"$link": BLOB_CID},
                "mimeType": "image/jpeg",
                "size": 20_000_000,
            },
        })
    }

    fn check(author: &str, space_type: &str, value: Value) -> Result<(), InvalidRecord> {
        let mut policy = ValidationPolicy::new(OWNER, [MEMBER])
            .with_space_uri(SPACE)
            .with_circle_id(CIRCLE);
        policy.space_type = space_type.to_string();
        let rkey = "3lstoryaaaaa2";
        let candidate = RecordCandidate {
            uri: format!("{SPACE}/{author}/{STORY}/{rkey}"),
            author_did: author.to_string(),
            collection: STORY.to_string(),
            rkey: rkey.to_string(),
            value,
        };
        validate_record(&candidate, &policy).map(drop)
    }

    fn accept(value: Value) -> Result<(), InvalidRecord> {
        check(OWNER, "blue.catbird.circle.encrypted", value)
    }

    /// The story with `change` applied to it.
    fn with(change: impl FnOnce(&mut Value)) -> Result<(), InvalidRecord> {
        let mut value = story();
        change(&mut value);
        accept(value)
    }

    #[test]
    fn the_owners_story_is_accepted_even_after_it_ended() {
        accept(story()).unwrap();
        with(|v| {
            v["createdAt"] = json!("2020-01-01T00:00:00.000Z");
            v["expiresAt"] = json!("2020-01-01T00:00:00.001Z");
        })
        .unwrap();
        with(|v| v["picture"]["mimeType"] = json!("application/octet-stream")).unwrap();
        with(|v| {
            let epoch = v["sealed"]["authorEpoch"].as_object_mut().unwrap();
            epoch.remove("previousEpochHead");
            epoch.remove("prevSig");
        })
        .unwrap();
    }

    #[test]
    fn stories_come_from_the_owner_of_an_encrypted_circle() {
        assert_eq!(
            check(MEMBER, "blue.catbird.circle.encrypted", story()),
            Err(InvalidRecord::StoryAuthor)
        );
        assert_eq!(
            check(OWNER, "blue.catbird.circle", story()),
            Err(InvalidRecord::EncryptedInPlaintextSpace)
        );
        assert_eq!(
            with(|v| v["circleId"] = json!("3jzfcijpj2z2b")),
            Err(InvalidRecord::CircleIdMismatch)
        );
    }

    #[test]
    fn every_object_is_closed() {
        for path in [
            "",
            "/sealed",
            "/sealed/authorEpoch",
            "/sealed/authorEpoch/attestation",
            "/sealed/sig",
            "/sealed/recipients/0",
            "/picture",
            "/picture/ref",
        ] {
            let result = with(|v| v.pointer_mut(path).unwrap()["extra"] = json!("x"));
            assert!(result.is_err(), "{path}");
        }
        assert!(with(|v| v["sealed"]["$type"] = json!("x.y.z")).is_err());
    }

    #[test]
    fn times_have_one_spelling_and_span_at_most_a_day() {
        for created in [
            "2026-12-24T12:00:00Z",
            "2026-12-24T12:00:00.000+00:00",
            "2026-12-25T12:00:00.000Z",
            "2026-12-24T11:59:59.999Z",
        ] {
            assert!(
                with(|v| v["createdAt"] = json!(created)).is_err(),
                "{created}"
            );
        }
    }

    #[test]
    fn sizes_are_those_of_the_library() {
        for (path, value) in [
            ("/sealed/recipients", json!(vec![b64(1169); 9])),
            ("/sealed/recipients", json!(vec![b64(1168); 8])),
            ("/sealed/recipients", json!("none")),
            ("/sealed/ciphertext", b64(0)),
            ("/sealed/ciphertext", b64(16385)),
            ("/sealed/sig", b64(63)),
            ("/sealed/serviceHalfCommitment", b64(31)),
            ("/sealed/authorEpoch/encryptionPubkey", b64(1215)),
            ("/sealed/authorEpoch/epochNumber", json!(-1)),
            ("/picture/size", json!(20_000_001)),
            ("/picture/ref", json!({"$link": "not a cid"})),
        ] {
            assert!(
                with(|v| *v.pointer_mut(path).unwrap() = value.clone()).is_err(),
                "{path}"
            );
        }
        for field in ["sealed", "picture", "expiresAt"] {
            assert!(with(|v| drop(v.as_object_mut().unwrap().remove(field))).is_err());
        }
    }
}
