// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::{AssignmentPayload, RecordPhase};
use crate::persistence::{AtomicWrite, PersistenceError, Store};

pub const OBJECT_TYPE: &str = "supervisor_application_assignment";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Binding {
    sandbox_id: String,
    generation: String,
    route: String,
}

pub fn object_id(sandbox_id: &str, generation: &str) -> String {
    format!(
        "application-assignment:{}:{sandbox_id}:{generation}",
        sandbox_id.len()
    )
}

pub async fn route(
    store: &Store,
    sandbox_id: &str,
    generation: &str,
) -> Result<Option<String>, PersistenceError> {
    let Some(record) = store
        .get(OBJECT_TYPE, &object_id(sandbox_id, generation))
        .await?
    else {
        return Ok(None);
    };
    let binding: Binding = serde_json::from_slice(&record.payload)
        .map_err(|error| PersistenceError::Decode(error.to_string()))?;
    if binding.sandbox_id != sandbox_id
        || binding.generation != generation
        || binding.route.is_empty()
    {
        return Err(PersistenceError::Decode(
            "invalid application assignment binding".into(),
        ));
    }
    Ok(Some(binding.route))
}

pub(super) async fn publish(
    store: &Store,
    assignment: &AssignmentPayload,
) -> Result<Option<AtomicWrite>, PersistenceError> {
    if assignment.dedicated
        || assignment.prepared
        || assignment.sandbox_id.is_empty()
        || assignment.phase != RecordPhase::Published
    {
        return Ok(None);
    }
    let id = object_id(&assignment.sandbox_id, &assignment.generation);
    let binding = Binding {
        sandbox_id: assignment.sandbox_id.clone(),
        generation: assignment.generation.clone(),
        route: assignment.route.clone(),
    };
    if let Some(record) = store.get(OBJECT_TYPE, &id).await? {
        let current: Binding = serde_json::from_slice(&record.payload)
            .map_err(|error| PersistenceError::Decode(error.to_string()))?;
        if current != binding {
            return Err(PersistenceError::Conflict {
                current_resource_version: Some(record.resource_version),
            });
        }
        return Ok(Some(AtomicWrite::CheckVersion {
            object_type: OBJECT_TYPE.into(),
            id,
            expected_version: record.resource_version,
        }));
    }
    Ok(Some(AtomicWrite::Create {
        object_type: OBJECT_TYPE.into(),
        name: id.clone(),
        id,
        workspace: String::new(),
        payload: serde_json::to_vec(&binding)
            .map_err(|error| PersistenceError::Encode(error.to_string()))?,
    }))
}

pub(super) async fn withdraw(
    store: &Store,
    assignment: &AssignmentPayload,
) -> Result<Option<AtomicWrite>, PersistenceError> {
    if assignment.dedicated || assignment.prepared || assignment.sandbox_id.is_empty() {
        return Ok(None);
    }
    let id = object_id(&assignment.sandbox_id, &assignment.generation);
    let Some(record) = store.get(OBJECT_TYPE, &id).await? else {
        return Ok(None);
    };
    let current: Binding = serde_json::from_slice(&record.payload)
        .map_err(|error| PersistenceError::Decode(error.to_string()))?;
    if current.sandbox_id != assignment.sandbox_id
        || current.generation != assignment.generation
        || current.route != assignment.route
    {
        return Ok(None);
    }
    Ok(Some(AtomicWrite::Delete {
        object_type: OBJECT_TYPE.into(),
        id,
        expected_version: record.resource_version,
    }))
}
