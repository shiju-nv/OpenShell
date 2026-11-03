// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::fs::PermissionsExt as _;

use tempfile::tempdir;

use super::*;

fn table(text: &str) -> toml::map::Map<String, toml::Value> {
    toml::from_str(text).unwrap()
}

#[test]
fn gateway_owned_keys_are_removed_and_the_rest_is_forwarded() {
    let plan = VmLaunchPlan::from_table(
        table(
            "driver_dir = \"/opt/drivers\"\nstate_dir = \"/var/lib/vm\"\nvcpus = 4\nunknown_to_the_gateway = true",
        ),
        None,
    )
    .unwrap();

    assert_eq!(plan.driver_dir, Some(PathBuf::from("/opt/drivers")));
    assert_eq!(plan.state_dir, PathBuf::from("/var/lib/vm"));
    let forwarded: toml::map::Map<String, toml::Value> = toml::from_str(&plan.table).unwrap();
    assert!(!forwarded.contains_key("driver_dir"));
    assert_eq!(forwarded["state_dir"].as_str(), Some("/var/lib/vm"));
    assert_eq!(forwarded["vcpus"].as_integer(), Some(4));
    assert_eq!(forwarded["unknown_to_the_gateway"].as_bool(), Some(true));
}

#[test]
fn an_empty_table_selects_the_default_state_dir() {
    let plan = VmLaunchPlan::from_table(table(""), None).unwrap();
    assert_eq!(plan.state_dir, VmLaunchPlan::default_state_dir());
    assert_eq!(plan.driver_dir, None);
    assert!(plan.table.trim().is_empty());

    let empty = VmLaunchPlan::from_table(table("state_dir = \"\""), None).unwrap();
    assert_eq!(empty.state_dir, VmLaunchPlan::default_state_dir());
}

#[test]
fn a_non_string_gateway_key_is_rejected() {
    assert!(VmLaunchPlan::from_table(table("driver_dir = 3"), None).is_err());
}

#[test]
fn resolve_driver_bin_uses_driver_dir_when_binary_present() {
    let dir = tempdir().unwrap();
    let driver = dir.path().join(DRIVER_BIN_NAME);
    std::fs::write(&driver, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&driver, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        resolve_compute_driver_bin(Some(dir.path())).unwrap(),
        driver
    );
}

#[test]
fn resolve_driver_bin_error_mentions_driver_dir_hint() {
    let dir = tempdir().unwrap();
    let error = resolve_compute_driver_bin(Some(dir.path()))
        .unwrap_err()
        .to_string();
    assert!(error.contains("driver_dir"), "{error}");
    assert!(error.contains("openshell-driver-vm"), "{error}");
}

#[test]
fn resolve_driver_search_dirs_include_libexec_fallbacks() {
    let dirs = launcher::default_driver_search_dirs(Some(PathBuf::from("/home/openshell")));
    assert_eq!(
        dirs.first(),
        Some(&PathBuf::from("/home/openshell/.local/libexec/openshell"))
    );
    assert!(dirs.contains(&PathBuf::from("/usr/libexec/openshell")));
    assert!(dirs.contains(&PathBuf::from("/usr/local/libexec/openshell")));
    assert!(dirs.contains(&PathBuf::from("/usr/local/libexec")));
}

#[test]
fn prepare_vm_state_dir_creates_and_restricts_the_directory() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let uid = rustix::process::geteuid().as_raw();

    prepare_vm_state_dir(&state, uid).unwrap();
    assert_eq!(
        std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );

    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
    prepare_vm_state_dir(&state, uid).unwrap();
    assert_eq!(
        std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn prepare_vm_state_dir_rejects_symlinks_and_the_wrong_owner() {
    let dir = tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let uid = rustix::process::geteuid().as_raw();

    let error = prepare_vm_state_dir(&link, uid).unwrap_err().to_string();
    assert!(error.contains("symlink"), "{error}");

    let error = prepare_vm_state_dir(&real, uid + 1)
        .unwrap_err()
        .to_string();
    assert!(error.contains("is owned by uid"), "{error}");
}

#[test]
fn driver_dir_comes_from_the_gateway_section_and_the_legacy_key_is_stripped() {
    let from_gateway = VmLaunchPlan::from_table(
        table("driver_dir = \"/legacy\"\nvcpus = 2"),
        Some(Path::new("/gateway")),
    )
    .unwrap();
    assert_eq!(from_gateway.driver_dir, Some(PathBuf::from("/gateway")));
    assert!(!from_gateway.table.contains("driver_dir"));

    let legacy_only = VmLaunchPlan::from_table(table("driver_dir = \"/legacy\""), None).unwrap();
    assert_eq!(legacy_only.driver_dir, Some(PathBuf::from("/legacy")));
    assert!(!legacy_only.table.contains("driver_dir"));

    let gateway_only = VmLaunchPlan::from_table(table(""), Some(Path::new("/gateway"))).unwrap();
    assert_eq!(gateway_only.driver_dir, Some(PathBuf::from("/gateway")));
}

#[test]
fn the_admission_policy_is_not_forwarded_in_the_driver_table() {
    let plan = VmLaunchPlan::from_table(
        table("allow_driver_config = true\n[resource_admission]\nenabled = false\nrequired_labels = {}\n"),
        None,
    )
    .unwrap();
    assert!(
        !plan.table.contains("allow_driver_config"),
        "{}",
        plan.table
    );
    assert!(!plan.table.contains("resource_admission"), "{}", plan.table);
}

#[tokio::test]
async fn spawn_keeps_sockets_short_and_preserves_long_state_dirs() {
    use openshell_driver_sdk::launch::{Launch, LaunchInfo};
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let state = dir.path().join("persistent-state".repeat(10));
    let plan = VmLaunchPlan::from_table(
        table(&format!("state_dir = {:?}", state.to_str().unwrap())),
        Some(dir.path()),
    )
    .unwrap();
    assert!(state.as_os_str().len() > openshell_core::unix_socket_path::MAX_LEN);
    let binary = dir.path().join(DRIVER_BIN_NAME);
    let record = dir.path().join("socket");
    // The child records bootstrap arguments; this test serves the launch protocol.
    std::fs::write(&binary, format!(
        "#!/bin/sh\ncat > '{}'\nprintf '%s' \"$3\" > '{}'\nprintf '%s' \"$5\" > '{}'\nexec sleep 60\n",
        dir.path().join("stdin").display(), record.display(), dir.path().join("peer").display()
    )).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let inputs = ConfigureInputs::from_environment(
        "127.0.0.1:8080".parse().unwrap(),
        None,
        "test",
        None,
        None,
        None,
    );
    let startup = spawn(&plan, "info", &inputs);
    let server = async {
        let socket = loop {
            if let Ok(path) = std::fs::read_to_string(&record)
                && !path.is_empty()
            {
                break PathBuf::from(path);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(socket.parent().unwrap().parent(), Some(Path::new("/tmp")));
        assert!(!socket.starts_with(&state));
        assert_eq!(
            std::fs::metadata(socket.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let launch = Launch::new(
            LaunchInfo {
                driver_name: "vm".to_string(),
                driver_version: "1.0".to_string(),
                features: Vec::new(),
            },
            |_| async { Ok(()) },
        );
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tonic::transport::Server::builder()
            .add_service(launch.into_server())
            .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener))
            .await
            .unwrap();
    };
    let endpoint = tokio::time::timeout(
        Duration::from_secs(10),
        Box::pin(async {
            tokio::select! {
                result = startup => result.unwrap(),
                () = server => panic!("launch server exited"),
            }
        }),
    )
    .await
    .unwrap();
    let socket = PathBuf::from(std::fs::read_to_string(&record).unwrap());
    assert_eq!(
        std::fs::read_to_string(dir.path().join("peer")).unwrap(),
        std::process::id().to_string()
    );
    let forwarded: toml::Value =
        toml::from_str(&std::fs::read_to_string(dir.path().join("stdin")).unwrap()).unwrap();
    assert_eq!(
        forwarded["state_dir"].as_str().unwrap(),
        state.to_str().unwrap()
    );
    std::fs::write(state.join("persistent"), "keep").unwrap();
    drop(endpoint);
    assert!(!socket.parent().unwrap().exists());
    assert_eq!(
        std::fs::read_to_string(state.join("persistent")).unwrap(),
        "keep"
    );

    // Retain failure and cancellation cleanup coverage through the same entry point.
    let script = std::fs::read_to_string(&binary).unwrap();
    for command in ["exit 23", "exec sleep 60"] {
        std::fs::remove_file(&record).unwrap();
        std::fs::write(&binary, script.replace("exec sleep 60", command)).unwrap();
        let mut startup = Box::pin(spawn(&plan, "info", &inputs));
        if command == "exit 23" {
            assert!(startup.await.is_err());
        } else {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    tokio::select! {
                        result = &mut startup => panic!("driver returned before cancellation: {result:?}"),
                        () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                    if std::fs::read_to_string(&record).is_ok_and(|path| !path.is_empty()) {
                        break;
                    }
                }
            }).await.unwrap();
            drop(startup);
        }
        let socket = PathBuf::from(std::fs::read_to_string(&record).unwrap());
        // The shared launcher's blocking startup finishes within its 30-second budget.
        tokio::time::timeout(Duration::from_secs(35), async {
            while socket.parent().unwrap().exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(state.join("persistent")).unwrap(),
            "keep"
        );
    }
}
