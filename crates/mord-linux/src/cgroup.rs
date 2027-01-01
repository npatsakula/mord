use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use uuid::Uuid;

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const MORD_SLICE: &str = "mord.slice";

/// Return the active cgroup v2 mount root (overridable via `MORD_CGROUP_ROOT` for testing).
pub fn cgroup_root() -> PathBuf {
    if let Ok(custom) = std::env::var("MORD_CGROUP_ROOT")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom.trim());
    }
    PathBuf::from(CGROUP_ROOT)
}

/// Manages per-application cgroup v2 scopes so an app and all of its child
/// processes inherit the same network interface and DNS policy.
#[derive(Debug, Clone)]
pub struct CgroupScope {
    pub id: Uuid,
    pub relative_path: String,
    pub full_path: PathBuf,
}

impl CgroupScope {
    pub fn for_app(id: Uuid) -> Self {
        Self::for_app_in_root(id, &cgroup_root())
    }

    pub fn for_app_in_root(id: Uuid, root: &Path) -> Self {
        let short = &id.simple().to_string()[..12];
        let relative_path = format!("{MORD_SLICE}/mord-{short}.scope");
        let full_path = root.join(&relative_path);
        Self {
            id,
            relative_path,
            full_path,
        }
    }

    /// Path to `cgroup.procs` inside this scope.
    pub fn procs_path(&self) -> PathBuf {
        self.full_path.join("cgroup.procs")
    }

    /// Create the parent `mord.slice` and app-specific cgroup v2 directory.
    pub fn create(&self) -> Result<()> {
        let slice_path = self
            .full_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| cgroup_root().join(MORD_SLICE));
        std::fs::create_dir_all(&slice_path)
            .with_context(|| format!("failed to create cgroup slice {}", slice_path.display()))?;
        std::fs::create_dir_all(&self.full_path)
            .with_context(|| format!("failed to create cgroup scope {}", self.full_path.display()))?;
        Ok(())
    }

    /// Attach a PID (and future children) to this cgroup v2 scope.
    pub fn attach_pid(&self, pid: u32) -> Result<()> {
        let procs = self.procs_path();
        std::fs::write(&procs, format!("{pid}\n"))
            .with_context(|| format!("failed to attach pid {pid} to {}", procs.display()))?;
        Ok(())
    }

    /// Read all live PIDs currently inside this cgroup v2 scope.
    pub fn list_pids(&self) -> Result<Vec<u32>> {
        let procs = self.procs_path();
        if !procs.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&procs)?;
        Ok(raw
            .lines()
            .filter_map(|line| line.trim().parse::<u32>().ok())
            .collect())
    }

    /// Terminate all processes inside this scope and remove the cgroup directory.
    pub fn kill_and_remove(&self, force: bool) -> Result<()> {
        let kill_file = self.full_path.join("cgroup.kill");
        if force && kill_file.exists() {
            let _ = std::fs::write(&kill_file, "1\n");
        } else {
            let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
            for pid in self.list_pids().unwrap_or_default() {
                unsafe {
                    libc::kill(pid as i32, sig);
                }
            }
        }
        // Wait briefly for exiting processes so `rmdir` succeeds cleanly on cgroup v2.
        for _ in 0..8 {
            if std::fs::remove_dir(&self.full_path).is_ok() || !self.full_path.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    }
}

/// Returns true if unified cgroup v2 is mounted on this Linux host.
pub fn is_cgroup_v2_available() -> bool {
    cgroup_root().join("cgroup.controllers").exists()
}

/// Async-signal-safe decimal formatter for writing a PID + newline into `cgroup.procs`
/// inside a `pre_exec` hook (zero heap allocations).
pub(crate) fn format_pid_line(pid: i32, buf: &mut [u8; 24]) -> usize {
    if pid <= 0 {
        buf[0] = b'0';
        buf[1] = b'\n';
        return 2;
    }
    let mut n = pid as u32;
    let mut rev = [0u8; 20];
    let mut len = 0usize;
    while n > 0 {
        rev[len] = b'0' + (n % 10) as u8;
        n /= 10;
        len += 1;
    }
    for i in 0..len {
        buf[i] = rev[len - 1 - i];
    }
    buf[len] = b'\n';
    len + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cgroup_scope_naming() {
        let id = Uuid::nil();
        let scope = CgroupScope::for_app_in_root(id, Path::new(CGROUP_ROOT));
        assert_eq!(scope.relative_path, "mord.slice/mord-000000000000.scope");
        assert_eq!(
            scope.full_path,
            PathBuf::from("/sys/fs/cgroup/mord.slice/mord-000000000000.scope")
        );
        assert_eq!(
            scope.procs_path(),
            PathBuf::from("/sys/fs/cgroup/mord.slice/mord-000000000000.scope/cgroup.procs")
        );
    }

    #[test]
    fn test_format_pid_line() {
        let mut buf = [0u8; 24];
        let n = format_pid_line(42195, &mut buf);
        assert_eq!(&buf[..n], b"42195\n");
    }
}
