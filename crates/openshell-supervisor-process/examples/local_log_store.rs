// SPDX-License-Identifier: Apache-2.0

//! Exercise supervisor-owned files across separate local processes.

use std::error::Error;
use std::io;
use std::path::Path;

use openshell_core::proto::{PlatformEvent, SandboxLogLine};
use openshell_supervisor_process::log_store::{Limits, LocalLogStore};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [directory, sandbox_id, operation, rest @ ..] = args.as_slice() else {
        return Err(usage().into());
    };
    let mut store = LocalLogStore::open(Path::new(directory), sandbox_id, Limits::default())?;
    match (operation.as_str(), rest) {
        ("append-log", [message]) => {
            let record = store.append_log(
                SandboxLogLine {
                    sandbox_id: sandbox_id.clone(),
                    source: "sandbox".into(),
                    level: "INFO".into(),
                    target: "local_log_store".into(),
                    message: message.clone(),
                    ..Default::default()
                },
                None,
            )?;
            store.sync()?;
            println!("{}", serde_json::to_string(record.as_ref())?);
        }
        ("append-event", [reason, message]) => {
            let record = store.append_platform(PlatformEvent {
                source: "local-harness".into(),
                r#type: "Normal".into(),
                reason: reason.clone(),
                message: message.clone(),
                ..Default::default()
            })?;
            store.sync()?;
            println!("{}", serde_json::to_string(record.as_ref())?);
        }
        ("tail", [limit]) => {
            for record in store.tail(limit.parse()?)? {
                println!("{}", serde_json::to_string(record.as_ref())?);
            }
        }
        _ => return Err(usage().into()),
    }
    Ok(())
}

fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: local_log_store ABSOLUTE_DIRECTORY SANDBOX_ID {append-log MESSAGE | append-event REASON MESSAGE | tail COUNT}",
    )
}
