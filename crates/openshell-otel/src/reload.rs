// SPDX-License-Identifier: Apache-2.0

//! Client TLS settings that are re-read from their files while connections
//! are made.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::watch;

use crate::{OtlpTls, TlsFileError};

/// The PEM files TLS settings are read from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsFiles {
    pub ca_file: Option<PathBuf>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}

impl TlsFiles {
    pub fn read(&self) -> Result<OtlpTls, TlsFileError> {
        OtlpTls::from_files(
            self.ca_file.as_deref(),
            self.cert_file.as_deref(),
            self.key_file.as_deref(),
        )
    }
}

/// What a reload of TLS files did.
#[derive(Debug)]
pub enum TlsReload {
    /// The files changed, and new connections use them.
    Applied,
    /// The files cannot be used. Connections keep the last valid settings.
    Failed(TlsFileError),
    /// The files can be used again after [`TlsReload::Failed`].
    Recovered,
}

/// TLS settings for client connections. Each new connection uses the current
/// settings, which a reloader can replace. Clones share them.
#[derive(Clone)]
pub struct ReloadableTls {
    current: watch::Receiver<Arc<OtlpTls>>,
    source: Option<Arc<Source>>,
}

/// The files settings were read from, and where reloads publish them.
struct Source {
    sender: watch::Sender<Arc<OtlpTls>>,
    files: TlsFiles,
    reloading: AtomicBool,
}

impl ReloadableTls {
    /// Settings that never change.
    #[must_use]
    pub fn fixed(tls: OtlpTls) -> Self {
        Self {
            current: watch::channel(Arc::new(tls)).1,
            source: None,
        }
    }

    /// Settings read from `files` now.
    pub fn from_files(files: TlsFiles) -> Result<Self, TlsFileError> {
        let (sender, current) = watch::channel(Arc::new(files.read()?));
        Ok(Self {
            current,
            source: Some(Arc::new(Source {
                sender,
                files,
                reloading: AtomicBool::new(false),
            })),
        })
    }

    /// Read the files again every `interval` from now on, until the last
    /// clone drops. `report` hears what each reload did. Only the first call
    /// on any clone starts reading. Fails outside a tokio runtime.
    pub fn reload_every(
        &self,
        interval: Duration,
        report: impl Fn(TlsReload) + Send + 'static,
    ) -> Result<(), crate::SetupError> {
        let Some(source) = &self.source else {
            return Ok(());
        };
        let files = source.files.clone();
        self.reload_with(interval, report, move || files.read())
    }

    fn reload_with(
        &self,
        interval: Duration,
        report: impl Fn(TlsReload) + Send + 'static,
        read: impl Fn() -> Result<OtlpTls, TlsFileError> + Clone + Send + 'static,
    ) -> Result<(), crate::SetupError> {
        let Some(source) = &self.source else {
            return Ok(());
        };
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| crate::SetupError::NoRuntime)?;
        if !source.reloading.swap(true, Ordering::AcqRel) {
            runtime.spawn(reload(Arc::downgrade(source), interval, report, read));
        }
        Ok(())
    }

    /// Settings that the returned function replaces.
    #[cfg(test)]
    pub(crate) fn replaceable(tls: OtlpTls) -> (Self, impl Fn(OtlpTls)) {
        let (sender, current) = watch::channel(Arc::new(tls));
        let tls = Self {
            current,
            source: None,
        };
        (tls, move |tls| {
            sender.send_replace(Arc::new(tls));
        })
    }

    /// The settings new connections use.
    #[must_use]
    pub fn current(&self) -> Arc<OtlpTls> {
        Arc::clone(&self.current.borrow())
    }
}

/// After a failed read, the delay before reading again, for a read that
/// straddled a renewal.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(1);
/// The longest delay between reads while the files cannot be used.
const RETRY_WHILE_FAILING: Duration = Duration::from_secs(30);

async fn reload<R>(source: Weak<Source>, interval: Duration, report: impl Fn(TlsReload), read: R)
where
    R: Fn() -> Result<OtlpTls, TlsFileError> + Clone + Send + 'static,
{
    let mut wait = interval;
    let mut retried = false;
    let mut reported: Option<String> = None;
    loop {
        tokio::time::sleep(wait).await;
        if source.strong_count() == 0 {
            return;
        }
        let Ok(read) = tokio::task::spawn_blocking(read_twice(read.clone())).await else {
            return;
        };
        let Some(source) = source.upgrade() else {
            return;
        };
        match read {
            Ok(None) => wait = RETRY_AFTER_FAILURE,
            Ok(Some(tls)) => {
                (wait, retried) = (interval, false);
                if reported.take().is_some() {
                    report(TlsReload::Recovered);
                }
                if **source.sender.borrow() != tls {
                    source.sender.send_replace(Arc::new(tls));
                    report(TlsReload::Applied);
                }
            }
            Err(_) if !retried => (wait, retried) = (RETRY_AFTER_FAILURE, true),
            Err(error) => {
                wait = interval.min(RETRY_WHILE_FAILING);
                let message = error.to_string();
                if reported.as_ref() != Some(&message) {
                    reported = Some(message);
                    report(TlsReload::Failed(error));
                }
            }
        }
    }
}

/// Settings read twice, or `None` when the reads differ: files replaced one
/// at a time can be read from two versions.
fn read_twice(
    read: impl Fn() -> Result<OtlpTls, TlsFileError>,
) -> impl FnOnce() -> Result<Option<OtlpTls>, TlsFileError> {
    move || {
        let first = read()?;
        Ok((read()? == first).then_some(first))
    }
}

impl From<OtlpTls> for ReloadableTls {
    fn from(tls: OtlpTls) -> Self {
        Self::fixed(tls)
    }
}

impl Default for ReloadableTls {
    fn default() -> Self {
        Self::fixed(OtlpTls::default())
    }
}

/// Equal when the current settings are.
impl PartialEq for ReloadableTls {
    fn eq(&self, other: &Self) -> bool {
        self.current() == other.current()
    }
}

impl Eq for ReloadableTls {}

impl std::fmt::Debug for ReloadableTls {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.current().fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use openshell_otel_test_support::TestPki;
    use tokio::sync::mpsc;
    use tokio::time::Instant;

    use super::*;

    const INTERVAL: Duration = Duration::from_mins(1);

    struct Files {
        dir: tempfile::TempDir,
    }

    impl Files {
        fn new(pki: &TestPki) -> Self {
            let files = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            files.write(pki);
            files
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn write(&self, pki: &TestPki) {
            self.write_ca(pki);
            self.write_cert(pki);
            self.write_key(pki);
        }

        fn write_ca(&self, pki: &TestPki) {
            std::fs::write(self.path("ca.pem"), &pki.ca_pem).unwrap();
        }

        fn write_cert(&self, pki: &TestPki) {
            std::fs::write(self.path("client.pem"), &pki.client.cert_pem).unwrap();
        }

        fn write_key(&self, pki: &TestPki) {
            std::fs::write(self.path("client-key.pem"), &pki.client.key_pem).unwrap();
        }

        fn tls_files(&self) -> TlsFiles {
            TlsFiles {
                ca_file: Some(self.path("ca.pem")),
                cert_file: Some(self.path("client.pem")),
                key_file: Some(self.path("client-key.pem")),
            }
        }
    }

    fn tls_of(pki: &TestPki) -> OtlpTls {
        OtlpTls::from_pem(
            Some(pki.ca_pem.as_bytes()),
            Some((
                pki.client.cert_pem.as_bytes(),
                pki.client.key_pem.as_bytes(),
            )),
        )
        .unwrap()
    }

    type Reports = mpsc::UnboundedReceiver<(Duration, TlsReload)>;

    fn reports() -> (impl Fn(TlsReload) + Send + 'static, Reports) {
        let (tx, rx) = mpsc::unbounded_channel();
        let start = Instant::now();
        let report = move |reload| {
            let _ = tx.send((start.elapsed(), reload));
        };
        (report, rx)
    }

    fn reloading(files: &Files) -> (ReloadableTls, Reports) {
        let tls = ReloadableTls::from_files(files.tls_files()).unwrap();
        let (report, reports) = reports();
        tls.reload_every(INTERVAL, report).unwrap();
        (tls, reports)
    }

    /// The next report, or `None` when none comes within `within`.
    async fn next(reports: &mut Reports, within: Duration) -> Option<(Duration, TlsReload)> {
        tokio::time::timeout(within, reports.recv())
            .await
            .ok()
            .flatten()
    }

    fn assert_key_mismatch(reload: &TlsReload, cert: &Path) {
        match reload {
            TlsReload::Failed(TlsFileError::KeyMismatch { cert: path, .. }) => {
                assert_eq!(path, cert);
            }
            other => panic!("expected a key mismatch, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn replaced_files_are_used_after_the_interval() {
        let (old, new) = (TestPki::generate(), TestPki::generate());
        let files = Files::new(&old);
        let (tls, mut reports) = reloading(&files);

        let quiet = INTERVAL * 2 + INTERVAL / 2;
        assert!(next(&mut reports, quiet).await.is_none());
        assert_eq!(*tls.current(), tls_of(&old));

        files.write(&new);
        let (at, reload) = next(&mut reports, INTERVAL * 2).await.unwrap();
        assert!(matches!(reload, TlsReload::Applied), "{reload:?}");
        assert_eq!(at, INTERVAL * 3);
        assert_eq!(*tls.current(), tls_of(&new));
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_that_straddles_a_renewal_is_retried_without_a_report() {
        let (old, new) = (TestPki::generate(), TestPki::generate());
        let files = Files::new(&old);
        let (tls, mut reports) = reloading(&files);

        files.write_cert(&new);
        tokio::time::sleep(INTERVAL + Duration::from_millis(500)).await;
        assert_eq!(*tls.current(), tls_of(&old));
        files.write_key(&new);
        files.write_ca(&new);

        let (at, reload) = next(&mut reports, INTERVAL).await.unwrap();
        assert!(matches!(reload, TlsReload::Applied), "{reload:?}");
        assert_eq!(at, INTERVAL + Duration::from_secs(1));
        assert_eq!(*tls.current(), tls_of(&new));
    }

    #[tokio::test(start_paused = true)]
    async fn a_lasting_failure_keeps_the_last_valid_settings_and_is_reported_once() {
        let (old, new) = (TestPki::generate(), TestPki::generate());
        let files = Files::new(&old);
        let (tls, mut reports) = reloading(&files);

        files.write_cert(&new);
        let (at, reload) = next(&mut reports, INTERVAL * 2).await.unwrap();
        assert_key_mismatch(&reload, &files.path("client.pem"));
        assert_eq!(at, INTERVAL + Duration::from_secs(1));
        assert!(next(&mut reports, Duration::from_mins(2)).await.is_none());
        assert_eq!(*tls.current(), tls_of(&old));

        files.write(&new);
        let (_, recovered) = next(&mut reports, Duration::from_secs(30)).await.unwrap();
        assert!(matches!(recovered, TlsReload::Recovered), "{recovered:?}");
        let (_, applied) = next(&mut reports, Duration::ZERO).await.unwrap();
        assert!(matches!(applied, TlsReload::Applied), "{applied:?}");
        assert_eq!(*tls.current(), tls_of(&new));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_with_another_cause_is_reported_again() {
        let (old, new) = (TestPki::generate(), TestPki::generate());
        let files = Files::new(&old);
        let (_tls, mut reports) = reloading(&files);

        files.write_cert(&new);
        let (_, reload) = next(&mut reports, INTERVAL * 2).await.unwrap();
        assert_key_mismatch(&reload, &files.path("client.pem"));

        std::fs::remove_file(files.path("client.pem")).unwrap();
        let (at, reload) = next(&mut reports, Duration::from_mins(1)).await.unwrap();
        assert_eq!(at, INTERVAL + Duration::from_secs(31));
        assert!(
            matches!(reload, TlsReload::Failed(TlsFileError::Read { .. })),
            "{reload:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reading_stops_when_the_last_clone_drops() {
        let files = Files::new(&TestPki::generate());
        let (tls, mut reports) = reloading(&files);
        let clone = tls.clone();
        drop(tls);
        tokio::time::sleep(INTERVAL * 2).await;
        assert!(!reports.is_closed(), "a clone still holds the settings");

        drop(clone);
        let closed = tokio::time::timeout(INTERVAL * 2, reports.recv()).await;
        assert!(matches!(closed, Ok(None)), "{closed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn settings_a_second_read_does_not_confirm_are_read_again() {
        let (old, new) = (TestPki::generate(), TestPki::generate());
        let files = Files::new(&old);
        let tls = ReloadableTls::from_files(files.tls_files()).unwrap();
        let mixed = OtlpTls::from_pem(
            Some(old.ca_pem.as_bytes()),
            Some((
                new.client.cert_pem.as_bytes(),
                new.client.key_pem.as_bytes(),
            )),
        )
        .unwrap();
        let reads = Arc::new(std::sync::Mutex::new(vec![mixed, tls_of(&new)]));
        let read = move || {
            let mut reads = reads.lock().unwrap();
            let tls = reads[0].clone();
            if reads.len() > 1 {
                reads.remove(0);
            }
            Ok(tls)
        };
        let (report, mut reports) = reports();
        tls.reload_with(INTERVAL, report, read).unwrap();

        let (at, reload) = next(&mut reports, INTERVAL * 2).await.unwrap();
        assert!(matches!(reload, TlsReload::Applied), "{reload:?}");
        assert_eq!(at, INTERVAL + Duration::from_secs(1));
        assert_eq!(*tls.current(), tls_of(&new));
    }

    #[tokio::test(start_paused = true)]
    async fn clones_share_one_reader() {
        let (old, new) = (TestPki::generate(), TestPki::generate());
        let files = Files::new(&old);
        let tls = ReloadableTls::from_files(files.tls_files()).unwrap();
        let clone = tls.clone();
        let (first, mut first_reports) = reports();
        let (second, mut second_reports) = reports();
        tls.reload_every(INTERVAL, first).unwrap();
        clone.reload_every(INTERVAL / 2, second).unwrap();

        files.write(&new);
        let (at, reload) = next(&mut first_reports, INTERVAL * 2).await.unwrap();
        assert!(matches!(reload, TlsReload::Applied), "{reload:?}");
        assert_eq!(at, INTERVAL);
        assert!(second_reports.try_recv().is_err());
        assert_eq!(*clone.current(), tls_of(&new));
    }
}
