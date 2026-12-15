// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `openshell secret`: workspace secrets used as shared minting material.
//!
//! Values are read from an environment variable or a file, never from a
//! command-line argument, and the gateway never returns them to this CLI.

use crate::color::Colorize;
use crate::commands::common::{format_epoch_ms, parse_key_value_pairs};
use crate::tls::{TlsOptions, grpc_client};
use miette::{IntoDiagnostic, Result, WrapErr, miette};
use openshell_core::proto::{
    CreateSecretRequest, DeleteSecretRequest, GetSecretRequest, ListSecretsRequest, Secret,
    SecretLabels, SecretRefreshUse, SetSecretRefreshUseRequest, UpdateSecretRequest,
    workspace_selector,
};
use std::path::Path;

/// Where a secret value comes from. At most one source may be given.
#[derive(Debug, Clone, Copy, Default)]
pub struct SecretValueSource<'a> {
    pub env: Option<&'a str>,
    pub file: Option<&'a Path>,
}

impl SecretValueSource<'_> {
    fn read(self) -> Result<Option<String>> {
        match (self.env, self.file) {
            (Some(_), Some(_)) => Err(miette!("pass only one of --value-env and --value-file")),
            (Some(var), None) => {
                let value = std::env::var(var)
                    .map_err(|_| miette!("--value-env requires local env var '{var}' to be set"))?;
                if value.is_empty() {
                    return Err(miette!("local env var '{var}' is empty"));
                }
                Ok(Some(value))
            }
            (None, Some(path)) => {
                // Stored exactly as read, including any trailing newline, so
                // a revealed value matches the file. Same as --value-env.
                let value = std::fs::read_to_string(path)
                    .into_diagnostic()
                    .wrap_err_with(|| format!("failed to read {}", path.display()))?;
                if value.is_empty() {
                    return Err(miette!("{} is empty", path.display()));
                }
                Ok(Some(value))
            }
            (None, None) => Ok(None),
        }
    }
}

pub struct SecretCreateInput<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub value: SecretValueSource<'a>,
    pub allowed_endpoints: &'a [String],
    pub labels: &'a [String],
}

pub async fn secret_create(
    server: &str,
    input: SecretCreateInput<'_>,
    output: &str,
    workspace: &str,
    tls: &TlsOptions,
) -> Result<()> {
    let value = input
        .value
        .read()?
        .ok_or_else(|| miette!("pass --value-env or --value-file"))?;
    let labels = parse_key_value_pairs(input.labels, "--label")?;
    let mut client = grpc_client(server, tls).await?;
    let secret = client
        .create_secret(CreateSecretRequest {
            workspace_scope: Some(workspace_selector(workspace.to_string())),
            name: input.name.to_string(),
            description: input.description.to_string(),
            value,
            // Endpoints make the value usable as refresh material; without
            // them the secret is reveal-only.
            refresh_use: (!input.allowed_endpoints.is_empty()).then(|| SecretRefreshUse {
                allowed_endpoints: input.allowed_endpoints.to_vec(),
            }),
            labels,
            request_id: String::new(),
        })
        .await
        .into_diagnostic()?
        .into_inner()
        .secret
        .ok_or_else(|| miette!("secret missing from response"))?;
    if crate::output::print_output_single(output, &secret, secret_to_json)? {
        return Ok(());
    }
    println!(
        "{} Created secret {}",
        "✓".green().bold(),
        secret_name(&secret)
    );
    Ok(())
}

pub struct SecretUpdateInput<'a> {
    pub name: &'a str,
    pub value: SecretValueSource<'a>,
    pub description: Option<&'a str>,
    pub labels: Option<&'a [String]>,
}

pub async fn secret_update(
    server: &str,
    input: SecretUpdateInput<'_>,
    output: &str,
    workspace: &str,
    tls: &TlsOptions,
) -> Result<()> {
    let value = input.value.read()?;
    let labels = input
        .labels
        .map(|labels| parse_key_value_pairs(labels, "--label"))
        .transpose()?
        .map(|labels| SecretLabels { labels });
    if value.is_none() && input.description.is_none() && labels.is_none() {
        return Err(miette!(
            "nothing to update; pass --value-env, --value-file, --description, or --label"
        ));
    }
    let mut client = grpc_client(server, tls).await?;
    let secret = client
        .update_secret(UpdateSecretRequest {
            workspace_scope: Some(workspace_selector(workspace.to_string())),
            name: input.name.to_string(),
            value,
            description: input.description.map(str::to_string),
            labels,
            expected_resource_version: None,
            request_id: String::new(),
        })
        .await
        .into_diagnostic()?
        .into_inner()
        .secret
        .ok_or_else(|| miette!("secret missing from response"))?;
    if crate::output::print_output_single(output, &secret, secret_to_json)? {
        return Ok(());
    }
    println!(
        "{} Updated secret {}",
        "✓".green().bold(),
        secret_name(&secret)
    );
    Ok(())
}

pub struct SecretEndpointsInput<'a> {
    pub name: &'a str,
    pub add: &'a [String],
    pub remove: &'a [String],
    pub clear: bool,
}

/// Apply `--add`, `--remove`, and `--clear` to the endpoints a secret allows.
/// `--remove` must name a listed endpoint exactly as `secret get` shows it.
fn edit_endpoints(current: &[String], input: &SecretEndpointsInput<'_>) -> Result<Vec<String>> {
    if input.clear {
        return Ok(Vec::new());
    }
    if input.add.is_empty() && input.remove.is_empty() {
        return Err(miette!(
            "nothing to update; pass --add, --remove, or --clear"
        ));
    }
    if let Some(missing) = input
        .remove
        .iter()
        .find(|endpoint| !current.contains(endpoint))
    {
        return Err(miette!(
            "secret '{}' does not allow {missing}; allowed endpoints: {}",
            input.name,
            if current.is_empty() {
                "none".to_string()
            } else {
                current.join(", ")
            }
        ));
    }
    let mut endpoints: Vec<String> = current
        .iter()
        .filter(|endpoint| !input.remove.contains(endpoint))
        .cloned()
        .collect();
    for endpoint in input.add {
        if !endpoints.contains(endpoint) {
            endpoints.push(endpoint.clone());
        }
    }
    Ok(endpoints)
}

pub async fn secret_update_endpoints(
    server: &str,
    input: SecretEndpointsInput<'_>,
    output: &str,
    workspace: &str,
    tls: &TlsOptions,
) -> Result<()> {
    let mut client = grpc_client(server, tls).await?;
    let current = client
        .get_secret(GetSecretRequest {
            workspace_scope: Some(workspace_selector(workspace.to_string())),
            name: input.name.to_string(),
        })
        .await
        .into_diagnostic()?
        .into_inner()
        .secret
        .ok_or_else(|| miette!("secret missing from response"))?;
    let metadata = current
        .metadata
        .as_ref()
        .ok_or_else(|| miette!("secret metadata missing from response"))?;
    let allowed_endpoints = edit_endpoints(
        current
            .refresh_use
            .as_ref()
            .map_or(&[], |refresh_use| refresh_use.allowed_endpoints.as_slice()),
        &input,
    )?;
    // The ID and version from the read above make the gateway reject the edit
    // if the secret changed or was replaced in between.
    let secret = client
        .set_secret_refresh_use(SetSecretRefreshUseRequest {
            workspace_scope: Some(workspace_selector(workspace.to_string())),
            name: input.name.to_string(),
            expected_id: metadata.id.clone(),
            expected_resource_version: metadata.resource_version,
            refresh_use: Some(SecretRefreshUse { allowed_endpoints }),
            request_id: String::new(),
        })
        .await
        .into_diagnostic()?
        .into_inner()
        .secret
        .ok_or_else(|| miette!("secret missing from response"))?;
    if crate::output::print_output_single(output, &secret, secret_to_json)? {
        return Ok(());
    }
    println!(
        "{} Updated allowed endpoints for secret {}: {}",
        "✓".green().bold(),
        secret_name(&secret),
        refresh_endpoints(&secret)
    );
    Ok(())
}

pub async fn secret_get(
    server: &str,
    name: &str,
    output: &str,
    workspace: &str,
    tls: &TlsOptions,
) -> Result<()> {
    let mut client = grpc_client(server, tls).await?;
    let secret = client
        .get_secret(GetSecretRequest {
            workspace_scope: Some(workspace_selector(workspace.to_string())),
            name: name.to_string(),
        })
        .await
        .into_diagnostic()?
        .into_inner()
        .secret
        .ok_or_else(|| miette!("secret missing from response"))?;
    if crate::output::print_output_single(output, &secret, secret_to_json)? {
        return Ok(());
    }
    println!("{}", "Secret:".cyan().bold());
    println!();
    println!("  {} {}", "Name:".dimmed(), secret_name(&secret));
    if !secret.description.is_empty() {
        println!("  {} {}", "Description:".dimmed(), secret.description);
    }
    println!(
        "  {} {}",
        "Refresh endpoints:".dimmed(),
        refresh_endpoints(&secret)
    );
    println!("  {} {}", "Value updated:".dimmed(), value_updated(&secret));
    if is_deleting(&secret) {
        println!(
            "  {} deletion did not finish; rerun `openshell secret delete {}`",
            "Deleting:".dimmed(),
            secret_name(&secret)
        );
    }
    if let Some(meta) = &secret.metadata
        && !meta.labels.is_empty()
    {
        let mut labels: Vec<_> = meta
            .labels
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        labels.sort();
        println!("  {} {}", "Labels:".dimmed(), labels.join(", "));
    }
    Ok(())
}

pub async fn secret_list(
    server: &str,
    page_size: i32,
    page_token: &str,
    label_selector: &str,
    output: &str,
    workspace: &str,
    tls: &TlsOptions,
) -> Result<()> {
    let mut client = grpc_client(server, tls).await?;
    let response = client
        .list_secrets(ListSecretsRequest {
            workspace_scope: Some(workspace_selector(workspace.to_string())),
            page_size,
            page_token: page_token.to_string(),
            label_selector: label_selector.to_string(),
        })
        .await
        .into_diagnostic()?
        .into_inner();
    if crate::output::print_paginated_output_collection(
        output,
        "secrets",
        &response.secrets,
        &response.next_page_token,
        secret_to_json,
    )? {
        return Ok(());
    }
    crate::output::print_next_page_token(&response.next_page_token);
    if response.secrets.is_empty() {
        println!("No secrets found.");
        return Ok(());
    }
    let name_width = response
        .secrets
        .iter()
        .map(|secret| secret_name(secret).len())
        .max()
        .unwrap_or(4)
        .max(4);
    println!(
        "{:<name_width$}  {:<8}  {:<20}  {}",
        "NAME".bold(),
        "STATUS".bold(),
        "VALUE UPDATED".bold(),
        "REFRESH ENDPOINTS".bold(),
    );
    for secret in &response.secrets {
        println!(
            "{:<name_width$}  {:<8}  {:<20}  {}",
            secret_name(secret),
            status(secret),
            value_updated(secret),
            refresh_endpoints(secret)
        );
    }
    Ok(())
}

pub async fn secret_delete(
    server: &str,
    names: &[String],
    workspace: &str,
    tls: &TlsOptions,
) -> Result<()> {
    let mut client = grpc_client(server, tls).await?;
    for name in names {
        let response = client
            .delete_secret(DeleteSecretRequest {
                workspace_scope: Some(workspace_selector(workspace.to_string())),
                name: name.clone(),
                allow_missing: true,
                request_id: String::new(),
            })
            .await
            .into_diagnostic()?
            .into_inner();
        if crate::run::deletion_completed(response.outcome)? {
            println!("{} Deleted secret {name}", "✓".green().bold());
        } else {
            println!("Secret '{name}' not found.");
        }
    }
    Ok(())
}

fn secret_name(secret: &Secret) -> &str {
    secret
        .metadata
        .as_ref()
        .map_or("", |meta| meta.name.as_str())
}

/// Endpoints a refresh may send the value to, or `reveal-only`.
fn refresh_endpoints(secret: &Secret) -> String {
    secret.refresh_use.as_ref().map_or_else(
        || "reveal-only".to_string(),
        |refresh_use| refresh_use.allowed_endpoints.join(", "),
    )
}

fn is_deleting(secret: &Secret) -> bool {
    secret
        .metadata
        .as_ref()
        .is_some_and(|meta| meta.deletion_time.is_some())
}

fn status(secret: &Secret) -> &'static str {
    if is_deleting(secret) {
        "deleting"
    } else {
        "active"
    }
}

fn value_updated(secret: &Secret) -> String {
    secret
        .value_update_time
        .as_ref()
        .and_then(|time| openshell_core::time::timestamp_to_millis(time).ok())
        .map_or_else(|| "-".to_string(), format_epoch_ms)
}

fn secret_to_json(secret: &Secret) -> serde_json::Value {
    let meta = secret.metadata.clone().unwrap_or_default();
    serde_json::json!({
        "name": meta.name,
        "id": meta.id,
        "workspace": meta.workspace,
        "resource_version": meta.resource_version,
        "labels": meta.labels,
        "description": secret.description,
        "refresh_use": secret.refresh_use.as_ref().map(|refresh_use| {
            serde_json::json!({ "allowed_endpoints": refresh_use.allowed_endpoints })
        }),
        "status": status(secret),
        "value_updated_at": secret
            .value_update_time
            .as_ref()
            .and_then(|time| openshell_core::time::timestamp_to_millis(time).ok())
            .map(format_epoch_ms),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_sources_are_exclusive_and_read_files_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "s3cret\r\n").unwrap();
        let file = SecretValueSource {
            env: None,
            file: Some(&path),
        };
        assert_eq!(
            file.read().unwrap().as_deref(),
            Some("s3cret\r\n"),
            "a trailing newline is part of the value"
        );

        let both = SecretValueSource {
            env: Some("OPENSHELL_UNUSED"),
            file: Some(&path),
        };
        assert!(both.read().is_err());
        assert!(SecretValueSource::default().read().unwrap().is_none());

        std::fs::write(&path, "").unwrap();
        assert!(file.read().is_err(), "an empty value is rejected");
    }

    #[test]
    fn json_output_never_carries_a_value_field() {
        let json = secret_to_json(&Secret::default());
        assert!(json.get("value").is_none());
        assert_eq!(json["status"], "active");
        assert!(json["refresh_use"].is_null());
        assert_eq!(refresh_endpoints(&Secret::default()), "reveal-only");
    }

    #[test]
    fn unfinished_deletions_are_reported() {
        let secret = Secret {
            metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
                deletion_time: Some(prost_types::Timestamp::default()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(status(&secret), "deleting");
        assert_eq!(secret_to_json(&secret)["status"], "deleting");
    }

    fn endpoints_input<'a>(
        add: &'a [String],
        remove: &'a [String],
        clear: bool,
    ) -> SecretEndpointsInput<'a> {
        SecretEndpointsInput {
            name: "app-key",
            add,
            remove,
            clear,
        }
    }

    #[test]
    fn endpoint_edits_add_remove_and_clear() {
        let a = "https://api.example.com/a".to_string();
        let b = "https://api.example.com/b".to_string();
        let current = [a.clone()];

        let added = edit_endpoints(
            &current,
            &endpoints_input(&[b.clone(), a.clone()], &[], false),
        )
        .unwrap();
        assert_eq!(
            added,
            [a.clone(), b.clone()],
            "adding a listed URL is a no-op"
        );

        let swapped = edit_endpoints(
            &current,
            &endpoints_input(std::slice::from_ref(&b), std::slice::from_ref(&a), false),
        )
        .unwrap();
        assert_eq!(swapped, std::slice::from_ref(&b));

        assert!(
            edit_endpoints(&current, &endpoints_input(&[], &[], true))
                .unwrap()
                .is_empty()
        );
        assert!(
            edit_endpoints(&current, &endpoints_input(&[], &[], false)).is_err(),
            "an edit must change something"
        );
        let err = edit_endpoints(
            &current,
            &endpoints_input(&[], std::slice::from_ref(&b), false),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("does not allow"),
            "removing an unlisted URL fails instead of silently doing nothing: {err}"
        );
    }
}
