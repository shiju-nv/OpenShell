// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Watch-maintained resource locators, never cached endpoint authority.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt as _;
use kube::Api;
use kube::core::{DynamicObject, ObjectMeta, PartialObjectMeta};
use kube::runtime::watcher::{self, Event};
use openshell_core::driver_utils::{
    LABEL_GATEWAY_ID, LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE, LABEL_SANDBOX_ID,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locator {
    pub namespace: String,
    pub name: String,
    uid: String,
}

impl Locator {
    pub fn matches(&self, metadata: &ObjectMeta, sandbox_id: &str, gateway_id: &str) -> bool {
        let label = |key| metadata.labels.as_ref().and_then(|labels| labels.get(key));
        metadata.namespace.as_ref() == Some(&self.namespace)
            && metadata.name.as_ref() == Some(&self.name)
            && metadata.uid.as_ref() == Some(&self.uid)
            && metadata.deletion_timestamp.is_none()
            && label(LABEL_SANDBOX_ID).is_some_and(|id| id == sandbox_id)
            && label(LABEL_GATEWAY_ID).is_some_and(|id| id == gateway_id)
            && label(LABEL_MANAGED_BY).is_some_and(|value| value == LABEL_MANAGED_BY_VALUE)
    }
}

#[derive(Default)]
struct State {
    ready: bool,
    // Key by resource name so label changes replace the previous association.
    objects: BTreeMap<(String, String), (String, Locator)>,
    by_id: BTreeMap<String, BTreeMap<(String, String), Locator>>,
}

impl State {
    fn remove(&mut self, key: &(String, String)) {
        if let Some((id, _)) = self.objects.remove(key)
            && let Some(locators) = self.by_id.get_mut(&id)
        {
            locators.remove(key);
            if locators.is_empty() {
                self.by_id.remove(&id);
            }
        }
    }

    fn apply(&mut self, metadata: ObjectMeta) {
        let (Some(namespace), Some(name)) = (&metadata.namespace, &metadata.name) else {
            return;
        };
        let key = (namespace.clone(), name.clone());
        self.remove(&key);
        let Some(uid) = metadata.uid.clone() else {
            return;
        };
        let Some(id) = metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
            .cloned()
        else {
            return;
        };
        if metadata.deletion_timestamp.is_some() {
            return;
        }
        let locator = Locator {
            namespace: namespace.clone(),
            name: name.clone(),
            uid,
        };
        self.by_id
            .entry(id.clone())
            .or_default()
            .insert(key.clone(), locator.clone());
        self.objects.insert(key, (id, locator));
    }

    fn delete(&mut self, metadata: &ObjectMeta) {
        let (Some(namespace), Some(name)) = (&metadata.namespace, &metadata.name) else {
            return;
        };
        let key = (namespace.clone(), name.clone());
        if self
            .objects
            .get(&key)
            .is_some_and(|(_, locator)| metadata.uid.as_ref() == Some(&locator.uid))
        {
            self.remove(&key);
        }
    }
}

#[derive(Clone, Default)]
pub struct AppEndpointIndex(Arc<Mutex<State>>);

impl AppEndpointIndex {
    pub fn lookup(&self, sandbox_id: &str) -> Option<Locator> {
        let state = self.0.lock().ok()?;
        if !state.ready {
            return None;
        }
        let locators = state.by_id.get(sandbox_id)?;
        if locators.len() != 1 {
            return None;
        }
        locators.values().next().cloned()
    }

    pub fn observe(&self, event: Event<ObjectMeta>) {
        let Ok(mut state) = self.0.lock() else { return };
        match event {
            Event::Init => *state = State::default(),
            Event::InitApply(metadata) | Event::Apply(metadata) => state.apply(metadata),
            Event::InitDone => state.ready = true,
            Event::Delete(metadata) => state.delete(&metadata),
        }
    }

    pub fn start(
        &self,
        api: Api<PartialObjectMeta<DynamicObject>>,
        selector: String,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let index = self.clone();
        tokio::spawn(async move {
            loop {
                if *shutdown.borrow() {
                    break;
                }
                let stream =
                    watcher::watcher(api.clone(), watcher::Config::default().labels(&selector));
                tokio::pin!(stream);
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => { index.observe(Event::Init); return; }
                        event = stream.next() => match event {
                            Some(Ok(event)) => index.observe(match event {
                                Event::Init => Event::Init,
                                Event::InitDone => Event::InitDone,
                                Event::Apply(object) => Event::Apply(object.metadata),
                                Event::InitApply(object) => Event::InitApply(object.metadata),
                                Event::Delete(object) => Event::Delete(object.metadata),
                            }),
                            Some(Err(error)) => {
                                tracing::warn!(%error, "application endpoint locator watch failed; relisting");
                                break;
                            }
                            None => break,
                        }
                    }
                }
                // Recreate the watcher after errors so recovery must complete
                // a fresh list; incremental events cannot revive a partial index.
                index.observe(Event::Init);
                tokio::select! {
                    _ = shutdown.changed() => return,
                    () = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
            index.observe(Event::Init);
        });
    }
}

#[cfg(test)]
mod tests;
