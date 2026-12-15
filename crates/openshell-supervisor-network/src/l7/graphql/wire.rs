// SPDX-License-Identifier: Apache-2.0

//! Detect duplicate protocol fields while decoding. Application-owned values
//! follow the usual object-key handling in `serde_json`.

use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor, value::SeqAccessDeserializer};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::fmt;

pub(in crate::l7) const REQUEST_FIELDS: [&str; 6] = [
    "query",
    "operationName",
    "extensions",
    "id",
    "documentId",
    "queryId",
];
pub(super) const PERSISTED_QUERY: &str = "persistedQuery";
pub(super) const SHA256_HASH: &str = "sha256Hash";
pub(in crate::l7) const WS_FIELDS: [&str; 3] = ["type", "id", "payload"];

pub(in crate::l7) fn is_websocket_operation(message_type: &str) -> bool {
    matches!(message_type, "subscribe" | "start")
}

#[derive(Clone, Copy)]
pub(in crate::l7) enum Shape {
    HttpBody,
    Extensions,
    WebSocket,
    Envelope,
    PersistedQuery,
}

impl Shape {
    fn fields(self) -> &'static [&'static str] {
        match self {
            Self::HttpBody | Self::Envelope => &REQUEST_FIELDS,
            Self::Extensions => &[PERSISTED_QUERY],
            Self::PersistedQuery => &[SHA256_HASH],
            Self::WebSocket => &WS_FIELDS,
        }
    }

    fn child(self, key: &str) -> Option<Self> {
        match (self, key) {
            (Self::HttpBody | Self::Envelope, "extensions") => Some(Self::Extensions),
            (Self::Extensions, PERSISTED_QUERY) => Some(Self::PersistedQuery),
            (Self::WebSocket, "payload") => Some(Self::Envelope),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Duplicates {
    wrapper: Option<&'static str>,
    operation: Option<&'static str>,
}

pub(in crate::l7) fn decode(bytes: &[u8], shape: Shape) -> Result<Value, String> {
    let mut duplicates = Duplicates::default();
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = FieldVisitor {
        shape,
        duplicates: &mut duplicates,
    }
    .deserialize(&mut decoder)
    .map_err(|e| e.to_string())?;
    decoder.end().map_err(|e| e.to_string())?;

    if let Some(name) = duplicates.wrapper {
        return Err(format!("duplicate GraphQL WebSocket field {name:?}"));
    }
    if let Some(name) = duplicates.operation {
        // A WebSocket control payload is opaque, and its type can follow its payload.
        let inspect = match shape {
            Shape::WebSocket => value["type"].as_str().is_some_and(is_websocket_operation),
            _ => true,
        };
        if inspect {
            return Err(format!("duplicate GraphQL field {name:?}"));
        }
    }
    Ok(value)
}

struct FieldVisitor<'a> {
    shape: Shape,
    duplicates: &'a mut Duplicates,
}

impl<'de> DeserializeSeed<'de> for FieldVisitor<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for FieldVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Value, A::Error> {
        let mut fields = Map::new();
        let protected = self.shape.fields();
        while let Some(key) = input.next_key::<String>()? {
            if fields.contains_key(&key)
                && let Some(name) = protected.iter().copied().find(|&name| key == name)
            {
                let duplicate = if matches!(self.shape, Shape::WebSocket) {
                    &mut self.duplicates.wrapper
                } else {
                    &mut self.duplicates.operation
                };
                duplicate.get_or_insert(name);
            }
            let value = if let Some(shape) = self.shape.child(&key) {
                input.next_value_seed(FieldVisitor {
                    shape,
                    duplicates: self.duplicates,
                })?
            } else {
                input.next_value()?
            };
            fields.insert(key, value);
        }
        Ok(Value::Object(fields))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Value, A::Error> {
        if !matches!(self.shape, Shape::HttpBody) {
            return Value::deserialize(SeqAccessDeserializer::new(input));
        }
        let mut batch = Vec::new();
        while let Some(item) = input.next_element_seed(FieldVisitor {
            shape: Shape::Envelope,
            duplicates: self.duplicates,
        })? {
            batch.push(item);
        }
        Ok(Value::Array(batch))
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}
