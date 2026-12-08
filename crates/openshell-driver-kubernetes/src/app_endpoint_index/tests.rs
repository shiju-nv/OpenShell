// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn metadata(namespace: &str, name: &str, uid: &str, id: &str) -> ObjectMeta {
    ObjectMeta {
        namespace: Some(namespace.into()),
        name: Some(name.into()),
        uid: Some(uid.into()),
        labels: Some(BTreeMap::from([
            (LABEL_SANDBOX_ID.into(), id.into()),
            (LABEL_GATEWAY_ID.into(), "gateway".into()),
            (LABEL_MANAGED_BY.into(), LABEL_MANAGED_BY_VALUE.into()),
        ])),
        ..Default::default()
    }
}

#[test]
fn partial_initialization_and_watch_reset_do_not_publish_locators() {
    let index = AppEndpointIndex::default();
    let object = metadata("ns", "sandbox", "uid", "id");
    index.observe(Event::InitApply(object.clone()));
    assert!(index.lookup("id").is_none());
    index.observe(Event::InitDone);
    assert!(index.lookup("id").is_some());
    index.observe(Event::Init);
    index.observe(Event::InitApply(object));
    assert!(index.lookup("id").is_none());
    index.observe(Event::InitDone);
    assert!(index.lookup("id").is_some());
    index.observe(Event::Init);
    index.observe(Event::InitDone);
    assert!(
        index.lookup("id").is_none(),
        "relisting removes absent resources"
    );
}

#[test]
fn duplicate_ids_across_namespaces_are_ambiguous() {
    let index = AppEndpointIndex::default();
    let first = metadata("ns-a", "same-name", "uid-a", "id");
    let second = metadata("ns-b", "same-name", "uid-b", "id");
    index.observe(Event::InitApply(first));
    index.observe(Event::InitApply(second.clone()));
    index.observe(Event::InitDone);
    assert!(index.lookup("id").is_none());
    index.observe(Event::Delete(second));
    assert_eq!(index.lookup("id").unwrap().namespace, "ns-a");
}

#[test]
fn delayed_deletion_cannot_remove_recreated_resource() {
    let index = AppEndpointIndex::default();
    let original = metadata("ns", "sandbox", "old", "id");
    let replacement = metadata("ns", "sandbox", "new", "id");
    index.observe(Event::InitApply(original.clone()));
    index.observe(Event::InitDone);
    let old = index.lookup("id").unwrap();
    index.observe(Event::Apply(replacement.clone()));
    index.observe(Event::Delete(original));
    assert!(!old.matches(&replacement, "id", "gateway"));
    assert!(
        index
            .lookup("id")
            .unwrap()
            .matches(&replacement, "id", "gateway")
    );
}

#[test]
fn label_reassignment_replaces_old_id_and_get_must_match_all_identity_fields() {
    let index = AppEndpointIndex::default();
    let mut object = metadata("ns", "sandbox", "uid", "old");
    index.observe(Event::InitApply(object.clone()));
    index.observe(Event::InitDone);
    object
        .labels
        .as_mut()
        .unwrap()
        .insert(LABEL_SANDBOX_ID.into(), "new".into());
    index.observe(Event::Apply(object.clone()));
    assert!(index.lookup("old").is_none());
    let locator = index.lookup("new").unwrap();
    assert!(locator.matches(&object, "new", "gateway"));
    assert!(!locator.matches(&object, "old", "gateway"));
    assert!(!locator.matches(&object, "new", "other-gateway"));
    object
        .labels
        .as_mut()
        .unwrap()
        .insert(LABEL_MANAGED_BY.into(), "foreign".into());
    assert!(!locator.matches(&object, "new", "gateway"));
}
