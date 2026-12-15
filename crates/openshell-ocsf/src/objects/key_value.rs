// SPDX-License-Identifier: Apache-2.0

//! OCSF `key_value_object`.

use serde::{Deserialize, Serialize};

/// OCSF Key Value object: one `{key:value}` pair, such as a tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyValue {
    pub name: String,

    /// Always present, even when empty: the schema requires `value` or
    /// `values`.
    pub value: String,
}

impl KeyValue {
    /// Tags from `pairs`, sorted by name.
    #[must_use]
    pub fn tags<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<Self> {
        let mut tags: Vec<Self> = pairs
            .into_iter()
            .map(|(name, value)| Self {
                name: name.to_string(),
                value: value.to_string(),
            })
            .collect();
        tags.sort_by(|a, b| a.name.cmp(&b.name));
        tags
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_sorted_and_keep_empty_values() {
        let tags = KeyValue::tags([("team", "agents"), ("run", "")]);

        assert_eq!(
            serde_json::to_value(tags).unwrap(),
            serde_json::json!([
                {"name": "run", "value": ""},
                {"name": "team", "value": "agents"},
            ])
        );
    }
}
