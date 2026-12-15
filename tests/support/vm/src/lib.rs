// SPDX-License-Identifier: Apache-2.0

//! The VM driver's sandbox state, for checks the gateway API can't make.
//!
//! The VM driver keeps each sandbox's request under
//! `<state_dir>/sandboxes/<id>/sandbox.pb`. The environment names the state
//! directory in `OPENSHELL_TEST_VM_STATE_DIR`, and the test must run as the
//! user that owns it. An environment that runs the VM driver sets it. A
//! missing variable fails the test; it never skips it.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use openshell_core::proto::compute::v1::DriverSandbox;
use prost::Message as _;
use testkit::{Error, Result, ResultExt as _};

pub const STATE_DIR_ENV: &str = "OPENSHELL_TEST_VM_STATE_DIR";

/// The VM driver's state directory.
#[derive(Clone, Debug)]
pub struct StateDir(PathBuf);

impl StateDir {
    /// Read [`STATE_DIR_ENV`].
    pub fn from_env() -> Result<Self> {
        testkit::required_env(STATE_DIR_ENV, "the VM driver's state directory")
            .map(|dir| Self(dir.into()))
    }

    /// The request the driver keeps for sandbox `name`.
    pub fn sandbox(&self, name: &str) -> Result<DriverSandbox> {
        let dir = self.0.join("sandboxes");
        let entries = std::fs::read_dir(&dir).context(format!("read {}", dir.display()))?;
        let mut names = Vec::new();
        for entry in entries {
            let path = entry
                .context(format!("read {}", dir.display()))?
                .path()
                .join("sandbox.pb");
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(Error::msg(format!("read {}: {err}", path.display()))),
            };
            let sandbox = DriverSandbox::decode(bytes.as_slice())
                .map_err(|err| Error::msg(format!("decode {}: {err}", path.display())))?;
            if sandbox.name == name {
                return Ok(sandbox);
            }
            names.push(sandbox.name);
        }
        Err(Error::msg(format!(
            "no VM sandbox {name} under {}; found {names:?}",
            dir.display()
        )))
    }

    /// The bootstrap token the driver launches sandbox `name` with.
    pub fn sandbox_token(&self, name: &str) -> Result<String> {
        let token = self
            .sandbox(name)?
            .spec
            .map(|spec| spec.sandbox_token)
            .unwrap_or_default();
        testkit::ensure!(
            !token.trim().is_empty(),
            "VM sandbox {name} has no sandbox token"
        );
        Ok(token)
    }
}

/// Fail unless the driver launches sandbox `name` with a token that hasn't
/// expired.
pub fn ensure_token_live(state: &StateDir, name: &str) -> Result {
    let expiry = token_expiry(&state.sandbox_token(name)?)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| Error::msg(format!("read the clock: {err}")))?
        .as_secs();
    testkit::ensure!(
        live(expiry, now),
        "the VM driver launches sandbox {name} with a token that expired at {expiry}; now is {now}"
    );
    Ok(())
}

/// Whether a token with `exp` claim `expiry` is live at `now`. A token
/// without a lifetime has 0.
fn live(expiry: u64, now: u64) -> bool {
    expiry == 0 || expiry > now
}

/// The `exp` claim of JWT `token`, unverified. A token without a lifetime has
/// 0.
pub fn token_expiry(token: &str) -> Result<u64> {
    let payload = token
        .trim()
        .split('.')
        .nth(1)
        .ok_or_else(|| Error::msg("the token has no payload"))?;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|err| Error::msg(format!("decode the token payload: {err}")))?;
    let claims: serde_json::Value =
        serde_json::from_slice(&payload).context("parse the token claims")?;
    claims["exp"]
        .as_u64()
        .ok_or_else(|| Error::msg(format!("the token has no numeric exp claim: {claims}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_expiry_claim() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"exp":42}"#);
        assert_eq!(token_expiry(&format!("h.{payload}.s")).unwrap(), 42);
        assert!(token_expiry("no-payload").is_err());
    }

    #[test]
    fn a_token_is_live_until_it_expires() {
        assert!(live(0, 100));
        assert!(live(101, 100));
        assert!(!live(100, 100));
    }
}
