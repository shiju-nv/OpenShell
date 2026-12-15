// SPDX-License-Identifier: Apache-2.0

//! OCSF `group` object.

use serde::{Deserialize, Serialize};

/// OCSF Group object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// Group identifier, such as a POSIX gid.
    pub uid: String,

    /// The account's relationship to the group, such as `Primary`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_label: Option<String>,
}
