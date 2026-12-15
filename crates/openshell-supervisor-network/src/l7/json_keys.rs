// SPDX-License-Identifier: Apache-2.0

use serde_json::{Map, Value};

fn folded(key: &str) -> impl Iterator<Item = char> + '_ {
    // Go folds two non-ASCII characters to ASCII letters: long s and Kelvin sign.
    key.chars().map(|ch| match ch {
        '\u{017f}' => 's',
        '\u{212a}' => 'k',
        _ => ch.to_ascii_lowercase(),
    })
}

/// Reject aliases of ASCII protocol fields that a Go JSON decoder can recognize.
pub(super) fn reject_aliases(
    object: &Map<String, Value>,
    canonical_names: &[&'static str],
) -> Result<(), &'static str> {
    debug_assert!(canonical_names.iter().all(|name| name.is_ascii()));
    for key in object.keys() {
        for &canonical in canonical_names {
            if key != canonical && folded(key).eq(folded(canonical)) {
                return Err(canonical);
            }
        }
    }
    Ok(())
}

/// Validate all requested names before returning their values, including absent fields.
pub(super) fn json_fields<'a, const N: usize>(
    object: &'a Map<String, Value>,
    names: [&'static str; N],
) -> Result<[Option<&'a Value>; N], &'static str> {
    reject_aliases(object, &names)?;
    Ok(names.map(|name| object.get(name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_fields_returns_canonical_values_and_absent_fields() {
        let map = serde_json::from_str(r#"{"query":"{ viewer }","other":1}"#).unwrap();
        let [query, operation_name] = json_fields(&map, ["query", "operationName"]).unwrap();
        assert_eq!(query.and_then(Value::as_str), Some("{ viewer }"));
        assert_eq!(operation_name, None);
    }

    #[test]
    fn rejects_aliases_of_any_selected_field() {
        for json in [
            r#"{"query":"{ viewer }","OperationName":"A"}"#,
            r#"{"OperationName":"A","operationName":"B"}"#,
        ] {
            let map = serde_json::from_str(json).unwrap();
            assert_eq!(
                reject_aliases(&map, &["query", "operationName"]),
                Err("operationName")
            );
        }
    }

    #[test]
    fn only_go_simple_folds_match_ascii_protocol_fields() {
        let fields = ["extensions", "operationName", "progressToken"];
        for (key, expected) in [
            ("extensions", None),
            ("EXTENSIONS", Some("extensions")),
            ("extenſions", Some("extensions")),
            ("progressTo\u{212A}en", Some("progressToken")),
            ("progreſſTo\u{212A}en", Some("progressToken")),
            ("progressTo\u{212A}enExtra", None),
            ("operatıonName", None),
            ("operatİonName", None),
            ("ｅxtensions", None),
            ("extensionsExtra", None),
        ] {
            let map = std::iter::once((key.to_owned(), Value::Null)).collect();
            assert_eq!(reject_aliases(&map, &fields).err(), expected, "{key}");
        }
    }
}
