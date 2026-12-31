//! Native OS application logging for Mord.
//!
//! - **macOS**: streams structured `tracing` events into **Apple Unified Logging (`os_log`)**
//!   under subsystem `io.mord.jailer` (inspectable via **Console.app** or `log stream`).
//! - **Linux**: streams structured `tracing` events into **systemd-journald** with syslog
//!   identifier `mord-<category>` (inspectable via `journalctl`).
//! - **Stderr**: optionally mirrors formatted logs to stderr during interactive terminal runs
//!   or when `RUST_LOG` / `MORD_LOG_STDERR` is set.

use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Reverse-DNS logging subsystem used in Apple Unified Logging (`os_log`).
pub const LOG_SUBSYSTEM: &str = "io.mord.jailer";

/// Human-readable description of the active OS logging backend for Engine & Logs UI / CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemLogInfo {
    pub backend: String,
    pub target: String,
    pub inspect_command: String,
}

pub fn system_log_info(category: &str) -> SystemLogInfo {
    #[cfg(target_os = "macos")]
    {
        SystemLogInfo {
            backend: "Apple Unified Logging (os_log)".to_string(),
            target: format!("{LOG_SUBSYSTEM} ({category})"),
            inspect_command: format!(
                "/usr/bin/log stream --predicate 'subsystem == \"{LOG_SUBSYSTEM}\"' --info"
            ),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let ident = format!("mord-{category}");
        SystemLogInfo {
            backend: "systemd-journald".to_string(),
            target: ident.clone(),
            inspect_command: format!("journalctl -t {ident} -f"),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        SystemLogInfo {
            backend: "Standard Error (tracing-subscriber)".to_string(),
            target: category.to_string(),
            inspect_command: "RUST_LOG=info mord".to_string(),
        }
    }
}

/// Initialize the global `tracing` subscriber with native OS logging (`os_log` on macOS,
/// `systemd-journald` on Linux) plus an optional stderr formatter.
///
/// Safe to call more than once (uses `try_init`).
pub fn init_logging(category: &str, default_stderr: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let enable_stderr = default_stderr
        || std::env::var_os("RUST_LOG").is_some()
        || std::env::var_os("MORD_LOG_STDERR").is_some();

    let fmt_layer = enable_stderr.then(|| {
        tracing_subscriber::fmt::layer()
            .with_target(true)
            .with_writer(std::io::stderr)
    });

    #[cfg(target_os = "macos")]
    {
        let oslog_layer = tracing_oslog::OsLogger::new(LOG_SUBSYSTEM, category);
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(oslog_layer)
            .with(fmt_layer)
            .try_init();
    }

    #[cfg(target_os = "linux")]
    {
        let ident = format!("mord-{category}");
        let journald_layer = tracing_journald::layer()
            .ok()
            .map(|layer| layer.with_syslog_identifier(ident));
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(journald_layer)
            .with(fmt_layer)
            .try_init();
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(fmt_layer)
            .try_init();
    }
}
