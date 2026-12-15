// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Windows named-pipe endpoints for remote compute drivers.
//!
//! An operator-provided driver endpoint is a path. On Unix it names a socket;
//! on Windows it names a local named pipe, `\\.\pipe\NAME`. The path form is
//! the only one accepted: it cannot name another machine or a filesystem path.

#[cfg(any(windows, test))]
use std::path::Path;

#[cfg(any(windows, test))]
const PIPE_PREFIX: &str = r"\\.\pipe\";

/// Validate a driver endpoint path as a local named pipe and return it as text.
///
/// Rejects remote pipes (`\\host\pipe\NAME`), plain filesystem paths, empty
/// names, and names containing separators or NUL.
#[cfg(any(windows, test))]
pub(super) fn pipe_path(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| "a Windows named pipe path must be valid Unicode".to_string())?;
    let name = text
        .get(..PIPE_PREFIX.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(PIPE_PREFIX))
        .map(|_| &text[PIPE_PREFIX.len()..])
        .ok_or_else(|| {
            format!("a Windows remote compute driver endpoint must be a local named pipe, {PIPE_PREFIX}NAME, got '{text}'")
        })?;
    if !plain_pipe_name(name) {
        return Err(format!(
            "invalid named pipe endpoint '{text}': expected {PIPE_PREFIX}NAME with a plain name"
        ));
    }
    Ok(format!("{PIPE_PREFIX}{name}"))
}

/// A plain name is what Windows would create as a pipe of exactly that name:
/// no separators, no `.` or `..` (which path normalisation turns into the device
/// or pipe root), no trailing dot or space (which it strips), and none of the
/// characters Windows reserves in names.
#[cfg(any(windows, test))]
fn plain_pipe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.ends_with(['.', ' '])
        && !name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
        && !name.chars().any(char::is_control)
}

#[cfg(windows)]
pub(super) use client::{current_user_sid, open_pipe, pipe_owner_sid, verify_pipe_owner};

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 security descriptors and handles.
mod client {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::time::Duration;

    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::{
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::PWSTR;

    fn win_err(error: windows::core::Error) -> io::Error {
        io::Error::other(error)
    }

    /// Memory Windows allocated for the caller, freed with `LocalFree` when dropped, so
    /// an early return cannot leak it.
    struct LocalAlloc(*mut c_void);

    impl Drop for LocalAlloc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer came from a Windows allocation this guard owns and
                // is freed exactly once, here.
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0)));
                }
            }
        }
    }

    /// A handle closed with `CloseHandle` when dropped.
    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by this process and this guard is its only
            // owner, so it is closed exactly once, here.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// The SID of the account this process runs as, in `S-1-5-...` text form.
    pub fn current_user_sid() -> io::Result<String> {
        // SAFETY: the standard two-call Win32 pattern. Every pointer passed is valid for
        // the duration of its call, the token handle and the SID string Windows allocates
        // are released by their guards on every path.
        unsafe {
            let mut raw = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw).map_err(win_err)?;
            let token = OwnedHandle(raw);
            let mut needed = 0u32;
            // The first call only reports the buffer size and is expected to fail.
            let _ = GetTokenInformation(token.0, TokenUser, None, 0, &raw mut needed);
            if needed == 0 {
                return Err(io::Error::last_os_error());
            }
            // u64 elements keep the buffer aligned for TOKEN_USER.
            let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(buffer.as_mut_ptr().cast::<c_void>()),
                needed,
                &raw mut needed,
            )
            .map_err(win_err)?;
            let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
            let mut sid_string = PWSTR::null();
            ConvertSidToStringSidW(user.User.Sid, &raw mut sid_string).map_err(win_err)?;
            let _sid_string = LocalAlloc(sid_string.0.cast::<c_void>());
            sid_string
                .to_string()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        }
    }

    /// The SID, in `S-1-5-...` text form, that owns the pipe behind `pipe`.
    ///
    /// Reading the owner needs only `READ_CONTROL`, which a pipe's access list grants
    /// to its owner whether or not either side is elevated.
    pub fn pipe_owner_sid(pipe: &impl AsRawHandle) -> io::Result<String> {
        let mut owner = PSID::default();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the handle belongs to `pipe` and outlives the call; both out pointers
        // are valid. `owner` points into `descriptor`, which Windows allocated; its guard
        // frees it, and the converted text, on every path once the text is copied.
        unsafe {
            GetSecurityInfo(
                HANDLE(pipe.as_raw_handle()),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&raw mut owner),
                None,
                None,
                None,
                Some(&raw mut descriptor),
            )
            .ok()
            .map_err(win_err)?;
            let _descriptor = LocalAlloc(descriptor.0);
            let mut sid_string = PWSTR::null();
            ConvertSidToStringSidW(owner, &raw mut sid_string).map_err(win_err)?;
            let _sid_string = LocalAlloc(sid_string.0.cast::<c_void>());
            sid_string
                .to_string()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        }
    }

    /// Refuse a pipe that is not owned by `trusted` (a SID in text form). A pipe name is
    /// first come, first served, so another local account could create the pipe under the
    /// driver's name and receive what is meant for the driver.
    pub fn verify_pipe_owner(pipe: &impl AsRawHandle, trusted: &str) -> io::Result<()> {
        let owner = pipe_owner_sid(pipe)?;
        if owner.eq_ignore_ascii_case(trusted) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "the pipe is owned by {owner}, not by the trusted account {trusted}; another account may have created it under the driver's name"
                ),
            ))
        }
    }

    /// Windows error code for "the pipe exists but no server instance is waiting".
    const ERROR_PIPE_BUSY: i32 = 231;
    const PIPE_BUSY_RETRY: Duration = Duration::from_millis(50);
    const PIPE_BUSY_LIMIT: Duration = Duration::from_secs(10);

    /// Open the pipe, waiting briefly while every server instance is busy. The
    /// client uses Tokio's default security quality of service, which does not
    /// let a rogue server impersonate the gateway. This does not check who serves
    /// the pipe: the caller must call [`verify_pipe_owner`] on the result, on every
    /// connection, before using it.
    pub async fn open_pipe(path: &str) -> io::Result<NamedPipeClient> {
        let wait = async {
            loop {
                match ClientOptions::new().open(path) {
                    Ok(client) => return Ok(client),
                    Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                        tokio::time::sleep(PIPE_BUSY_RETRY).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        tokio::time::timeout(PIPE_BUSY_LIMIT, wait)
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "named pipe stayed busy",
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_local_pipe_path_is_accepted_and_normalised() {
        assert_eq!(
            pipe_path(Path::new(r"\\.\pipe\openshell-driver")).unwrap(),
            r"\\.\pipe\openshell-driver"
        );
        // Dots, dashes and digits inside a name are ordinary.
        assert_eq!(
            pipe_path(Path::new(r"\\.\pipe\openshell.driver-2_v1")).unwrap(),
            r"\\.\pipe\openshell.driver-2_v1"
        );
        assert_eq!(
            pipe_path(Path::new(r"\\.\PIPE\openshell-driver")).unwrap(),
            r"\\.\pipe\openshell-driver",
            "the device prefix is case-insensitive on Windows"
        );
    }

    #[test]
    fn anything_that_is_not_a_plain_local_pipe_is_refused() {
        for path in [
            r"\\server\pipe\openshell-driver",
            r"C:\run\openshell\driver.sock",
            "/run/openshell/driver.sock",
            r"\\.\pipe\",
            r"\\.\pipe\nested\name",
            r"\\.\pipe\a/b",
            "driver",
            "",
            // Names that Windows would normalise to a different object.
            r"\\.\pipe\.",
            r"\\.\pipe\..",
            r"\\.\pipe\name.",
            r"\\.\pipe\name ",
            // Reserved characters, control characters and NUL.
            r"\\.\pipe\a:b",
            r"\\.\pipe\a*b",
            r"\\.\pipe\a?b",
            "\\\\.\\pipe\\a\0b",
            "\\\\.\\pipe\\a\nb",
            // Other device and slash forms are refused rather than normalised.
            r"\\?\pipe\x",
            "//./pipe/x",
        ] {
            assert!(
                pipe_path(Path::new(path)).is_err(),
                "{path:?} must not be accepted as a local named pipe"
            );
        }
    }

    #[test]
    fn the_error_names_the_expected_form() {
        let error = pipe_path(Path::new(r"C:\run\driver.sock")).unwrap_err();
        assert!(error.contains(r"\\.\pipe\NAME"), "{error}");
    }
}
