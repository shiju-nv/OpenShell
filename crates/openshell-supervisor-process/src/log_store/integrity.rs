// SPDX-License-Identifier: Apache-2.0

//! Authenticated, bounded handoff snapshots. A valid snapshot is not a freshness proof.

use super::Record;
use serde::{Deserialize, Serialize};
use std::io;
use zeroize::Zeroizing;

pub const MAX_MIRROR_BYTES: usize = 512 * 1024;
pub const MAX_MIRROR_RECORDS: usize = 2000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    pub key_id: String,
    pub previous: String,
    pub tag: String,
}

#[derive(Clone)]
pub struct IntegrityKey {
    root: Zeroizing<[u8; 32]>,
    key_id: String,
    sandbox_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mirror {
    version: u32,
    records: Vec<Record>,
    tag: String,
}

/// Diagnostic count only; parsing does not authenticate these candidates.
pub(super) fn candidate_count(bytes: &[u8]) -> Option<usize> {
    #[derive(Deserialize)]
    struct Candidates {
        records: Vec<serde::de::IgnoredAny>,
    }
    if bytes.len() > MAX_MIRROR_BYTES {
        return None;
    }
    let candidates: Candidates = serde_json::from_slice(bytes).ok()?;
    Some(candidates.records.len())
}

impl IntegrityKey {
    /// SSH host identities are sandbox-lifetime secrets already held by the
    /// credential issuer and delivered only in trusted supervisor launch material.
    pub fn derive(sandbox_id: &str, private_identity: &str) -> io::Result<Self> {
        if private_identity.is_empty() {
            return Err(invalid("missing log integrity identity"));
        }
        let mut domain = b"openshell/sandbox-log-root/v1\0".to_vec();
        domain.extend_from_slice(sandbox_id.as_bytes());
        let root =
            openshell_crypto::hmac_sha256(private_identity.as_bytes(), &domain).map_err(crypto)?;
        Ok(Self {
            root: Zeroizing::new(root),
            sandbox_id: sandbox_id.into(),
            key_id: uuid::Uuid::new_v4().simple().to_string(),
        })
    }

    fn signing_key(&self, key_id: &str) -> io::Result<Zeroizing<[u8; 32]>> {
        if key_id.len() != 32 || !key_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("invalid log signing context"));
        }
        let mut domain = b"openshell/sandbox-log-signing/v1\0".to_vec();
        domain.extend_from_slice(key_id.as_bytes());
        openshell_crypto::hmac_sha256(self.root.as_ref(), &domain)
            .map(Zeroizing::new)
            .map_err(crypto)
    }

    pub fn sign(&self, record: &mut Record, previous: String) -> io::Result<()> {
        if record.sandbox_id != self.sandbox_id {
            return Err(invalid("foreign log record"));
        }
        record.integrity = Some(Seal {
            key_id: self.key_id.clone(),
            previous,
            tag: String::new(),
        });
        let bytes = canonical(record)?;
        let key = self.signing_key(&self.key_id)?;
        let tag = openshell_crypto::hmac_sha256(key.as_ref(), &bytes).map_err(crypto)?;
        record.integrity.as_mut().expect("seal set").tag = hex::encode(tag);
        Ok(())
    }

    fn verify(&self, record: &Record) -> io::Result<()> {
        if record.sandbox_id != self.sandbox_id
            || record.schema_version != super::SCHEMA_VERSION
            || record.sequence == 0
            || record.epoch.len() != 32
            || !record.epoch.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid("invalid recovered log identity or sequence"));
        }
        if canonical(record)?.len() + 1 > 64 * 1024 {
            return Err(invalid("oversized recovered log record"));
        }
        let seal = record
            .integrity
            .as_ref()
            .ok_or_else(|| invalid("unsigned recovered log record"))?;
        let tag = decode_tag(&seal.tag)?;
        let key = self.signing_key(&seal.key_id)?;
        let mut unsigned = record.clone();
        unsigned
            .integrity
            .as_mut()
            .expect("seal checked")
            .tag
            .clear();
        openshell_crypto::verify_hmac_sha256(key.as_ref(), &canonical(&unsigned)?, &tag)
            .map_err(crypto)
    }

    /// Re-sign the bounded authoritative window, including any legacy local
    /// records, with an authenticated manifest that binds its count and tail.
    pub fn snapshot(&self, records: Vec<std::sync::Arc<Record>>) -> io::Result<Vec<u8>> {
        self.snapshot_with_limit(records, MAX_MIRROR_BYTES)
    }

    pub fn snapshot_with_limit(
        &self,
        records: Vec<std::sync::Arc<Record>>,
        limit: usize,
    ) -> io::Result<Vec<u8>> {
        if !(4096..=MAX_MIRROR_BYTES).contains(&limit) {
            return Err(invalid("invalid log mirror byte limit"));
        }
        let mut bytes = 512;
        let mut selected = Vec::new();
        for record in records.into_iter().rev().take(MAX_MIRROR_RECORDS) {
            let size = canonical(record.as_ref())?.len() + 256;
            if bytes + size > limit {
                break;
            }
            bytes += size;
            selected.push((*record).clone());
        }
        selected.reverse();
        let mut previous = String::new();
        for record in &mut selected {
            if record.integrity.is_some() {
                self.verify(record)?;
            }
            self.sign(record, previous.clone())?;
            previous.clone_from(&record.integrity.as_ref().expect("signed").tag);
        }
        let mut mirror = Mirror {
            version: 1,
            records: selected,
            tag: String::new(),
        };
        mirror.tag = hex::encode(
            openshell_crypto::hmac_sha256(self.root.as_ref(), &manifest(&mirror)?)
                .map_err(crypto)?,
        );
        let encoded = serde_json::to_vec(&mirror)?;
        if encoded.len() > limit {
            return Err(invalid("log mirror exceeds byte limit"));
        }
        Ok(encoded)
    }

    pub fn recover(&self, bytes: &[u8]) -> io::Result<Vec<Record>> {
        if bytes.len() > MAX_MIRROR_BYTES {
            return Err(invalid("log mirror exceeds byte limit"));
        }
        let mut mirror: Mirror = serde_json::from_slice(bytes)?;
        if mirror.version != 1 || mirror.records.len() > MAX_MIRROR_RECORDS {
            return Err(invalid("invalid log mirror version or count"));
        }
        let tag = decode_tag(&mirror.tag)?;
        mirror.tag.clear();
        openshell_crypto::verify_hmac_sha256(self.root.as_ref(), &manifest(&mirror)?, &tag)
            .map_err(crypto)?;
        let mut previous = String::new();
        let mut identity: Option<(String, u64)> = None;
        for record in &mirror.records {
            self.verify(record)?;
            if let Some((epoch, sequence)) = &identity
                && (record.epoch != *epoch || Some(record.sequence) != sequence.checked_add(1))
            {
                return Err(invalid("discontinuous recovered log sequence"));
            }
            let seal = record.integrity.as_ref().expect("verified");
            if seal.previous != previous {
                return Err(invalid("discontinuous recovered log chain"));
            }
            previous.clone_from(&seal.tag);
            identity = Some((record.epoch.clone(), record.sequence));
        }
        for record in &mut mirror.records {
            record.recovered = true;
            sanitize(record);
            record.integrity = None;
        }
        Ok(mirror.records)
    }
}

fn decode_tag(tag: &str) -> io::Result<[u8; 32]> {
    let mut decoded = [0; 32];
    hex::decode_to_slice(tag, &mut decoded).map_err(|_| invalid("invalid log integrity tag"))?;
    Ok(decoded)
}

fn manifest(mirror: &Mirror) -> io::Result<Vec<u8>> {
    let mut bytes = b"openshell/sandbox-log-mirror/v1\0".to_vec();
    bytes.extend_from_slice(&canonical(mirror)?);
    Ok(bytes)
}

fn canonical(value: &impl Serialize) -> io::Result<Vec<u8>> {
    fn ordered(value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => {
                let sorted: std::collections::BTreeMap<_, _> = map.into_iter().collect();
                serde_json::Value::Object(
                    sorted.into_iter().map(|(k, v)| (k, ordered(v))).collect(),
                )
            }
            serde_json::Value::Array(values) => {
                serde_json::Value::Array(values.into_iter().map(ordered).collect())
            }
            value => value,
        }
    }
    Ok(serde_json::to_vec(&ordered(serde_json::to_value(value)?))?)
}

fn sanitize(record: &mut Record) {
    fn safe(value: &mut String) {
        let mut escaped = String::with_capacity(value.len());
        for c in value.chars() {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                escaped.extend(c.escape_unicode());
            } else {
                escaped.push(c);
            }
        }
        *value = escaped;
    }
    fn safe_json(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(value) => safe(value),
            serde_json::Value::Array(values) => values.iter_mut().for_each(safe_json),
            serde_json::Value::Object(values) => {
                *values = std::mem::take(values)
                    .into_iter()
                    .map(|(mut key, mut value)| {
                        safe(&mut key);
                        safe_json(&mut value);
                        (key, value)
                    })
                    .collect();
            }
            _ => {}
        }
    }
    match &mut record.entry {
        super::Entry::Log {
            source,
            level,
            target,
            message,
            fields,
            ocsf,
            ..
        } => {
            if let Some(ocsf) = ocsf {
                safe_json(ocsf);
            }
            for value in [source, level, target, message] {
                safe(value);
            }
            *fields = std::mem::take(fields)
                .into_iter()
                .map(|(mut k, mut v)| {
                    safe(&mut k);
                    safe(&mut v);
                    (k, v)
                })
                .collect();
        }
        super::Entry::Platform {
            source,
            event_type,
            reason,
            message,
            metadata,
            ..
        } => {
            for value in [source, event_type, reason, message] {
                safe(value);
            }
            *metadata = std::mem::take(metadata)
                .into_iter()
                .map(|(mut k, mut v)| {
                    safe(&mut k);
                    safe(&mut v);
                    (k, v)
                })
                .collect();
        }
    }
}

fn crypto(error: openshell_crypto::CryptoError) -> io::Error {
    match error {
        openshell_crypto::CryptoError::Authentication => {
            invalid("log integrity authentication failed")
        }
        _ => io::Error::other("log integrity backend operation failed"),
    }
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_store::Limits;

    #[test]
    fn recovery_sanitizes_nested_native_ocsf_and_discards_the_original_seal() {
        let root = tempfile::tempdir().unwrap();
        let mut store =
            super::super::LocalLogStore::open(root.path(), "sandbox-a", Limits::default()).unwrap();
        store.install_integrity("private identity").unwrap();
        store
            .append_log(
                openshell_core::proto::SandboxLogLine {
                    sandbox_id: "sandbox-a".into(),
                    message: "message".into(),
                    ..Default::default()
                },
                Some(serde_json::json!({"nested": [{"\u{1b}key": "\u{202e}value\n"}]})),
            )
            .unwrap();
        let key = IntegrityKey::derive("sandbox-a", "private identity").unwrap();
        let recovered = key.recover(&store.mirror().unwrap()).unwrap();
        assert!(recovered[0].integrity.is_none());
        let super::super::Entry::Log {
            ocsf: Some(value), ..
        } = &recovered[0].entry
        else {
            panic!("expected native OCSF");
        };
        assert_eq!(value["nested"][0]["\\u{1b}key"], "\\u{202e}value\\u{a}");
    }

    #[test]
    fn signed_windows_reject_edits_reordering_deletion_and_foreign_identities() {
        let root = tempfile::tempdir().unwrap();
        let mut store =
            super::super::LocalLogStore::open(root.path(), "sandbox-a", Limits::default()).unwrap();
        for message in ["one", "two", "three"] {
            store
                .append_log(
                    openshell_core::proto::SandboxLogLine {
                        sandbox_id: "sandbox-a".into(),
                        message: message.into(),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap();
        }
        let key = IntegrityKey::derive("sandbox-a", "private test identity").unwrap();
        let bytes = key.snapshot(store.tail(100).unwrap()).unwrap();
        let replacement = IntegrityKey::derive("sandbox-a", "private test identity").unwrap();
        assert!(
            replacement
                .recover(&bytes)
                .unwrap()
                .iter()
                .all(|r| r.recovered)
        );
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for modification in 0..3 {
            let mut edited = value.clone();
            let records = edited["records"].as_array_mut().unwrap();
            match modification {
                0 => records[0]["entry"]["message"] = "forged".into(),
                1 => records.swap(0, 1),
                _ => {
                    records.pop();
                }
            }
            assert!(
                replacement
                    .recover(&serde_json::to_vec(&edited).unwrap())
                    .is_err()
            );
        }
        assert!(
            IntegrityKey::derive("sandbox-b", "private test identity")
                .unwrap()
                .recover(&bytes)
                .is_err()
        );
        assert!(
            IntegrityKey::derive("sandbox-a", "different identity")
                .unwrap()
                .recover(&bytes)
                .is_err()
        );
        assert!(replacement.recover(&vec![0; MAX_MIRROR_BYTES + 1]).is_err());
    }

    #[test]
    fn recovery_replaces_the_cursor_space_and_labels_and_escapes_imported_records() {
        let old = tempfile::tempdir().unwrap();
        let new = tempfile::tempdir().unwrap();
        let mut source =
            super::super::LocalLogStore::open(old.path(), "sandbox-a", Limits::default()).unwrap();
        source.install_integrity("private test identity").unwrap();
        let line = |message: &str| openshell_core::proto::SandboxLogLine {
            sandbox_id: "sandbox-a".into(),
            message: message.into(),
            ..Default::default()
        };
        let last = source
            .append_log(line("historical\u{1b}[31m\nforged prefix"), None)
            .unwrap();
        let bytes = source.mirror().unwrap();
        let mut destination =
            super::super::LocalLogStore::open(new.path(), "sandbox-a", Limits::default()).unwrap();
        destination
            .install_integrity("private test identity")
            .unwrap();
        destination
            .append_log(line("new supervisor startup"), None)
            .unwrap();
        assert_eq!(destination.import_mirror(&bytes).unwrap(), 1);
        let records = destination.tail(10).unwrap();
        assert_ne!(records[0].epoch, last.epoch);
        assert!(records[0].recovered);
        assert!(!records[1].recovered);
        assert_eq!(records[1].sequence, last.sequence + 1);
        assert_eq!(records[1].epoch, records[0].epoch);
        if let super::super::Entry::Log { message, .. } = &records[0].entry {
            assert!(!message.chars().any(char::is_control));
            assert!(message.contains("historical"));
        } else {
            panic!("expected recovered log");
        }
        assert_eq!(
            destination
                .read_after(Some(&last.cursor()), 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let recovered_cursor = records[0].cursor();
        let continuation = destination.read_after(Some(&recovered_cursor), 10).unwrap();
        assert_eq!(continuation.records.len(), 1);
        drop(destination);
        let reopened =
            super::super::LocalLogStore::open(new.path(), "sandbox-a", Limits::default()).unwrap();
        assert_eq!(reopened.tail(10).unwrap()[0].cursor(), recovered_cursor);
        assert!(reopened.tail(10).unwrap()[0].recovered);
        assert!(!new.path().join("sandbox-a/.recovery-pending").exists());
    }
}
