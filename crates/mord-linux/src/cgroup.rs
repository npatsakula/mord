use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use uuid::Uuid;

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const MORD_SLICE: &str = "mord.slice";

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
        let short = &id.simple().to_string()[..12];
        let relative_path = format!("{MORD_SLICE}/mord-{short}.scope");
        let full_path = Path::new(CGROUP_ROOT).join(&relative_path);
        Self {
            id,
            relative_path,
            full_path,
        }
    }

    /// Create the parent `mord.slice` and app-specific cgroup v2 directory.
    pub fn create(&self) -> Result<()> {
        let slice_path = Path::new(CGROUP_ROOT).join(MORD_SLICE);
        std::fs::create_dir_all(&slice_path)
            .with_context(|| format!("failed to create cgroup slice {}", slice_path.display()))?;
        std::fs::create_dir_all(&self.full_path)
            .with_context(|| format!("failed to create cgroup scope {}", self.full_path.display()))?;
        Ok(())
    }

    /// Attach a PID (and future children) to this cgroup v2 scope.
    pub fn attach_pid(&self, pid: u32) -> Result<()> {
        let procs = self.full_path.join("cgroup.procs");
        std::fs::write(&procs, format!("{pid}\n"))
            .with_context(|| format!("failed to attach pid {pid} to {}", procs.display()))?;
        Ok(())
    }

    /// Read all live PIDs currently inside this cgroup v2 scope.
    pub fn list_pids(&self) -> Result<Vec<u32>> {
        let procs = self.full_path.join("cgroup.procs");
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
        let _ = std::fs::remove_dir(&self.full_path);
        Ok(())
    }
}

/// Returns true if unified cgroup v2 is mounted on this Linux host.
pub fn is_cgroup_v2_available() -> bool {
    Path::new(CGROUP_ROOT).join("cgroup.controllers").exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cgroup_scope_naming() {
        let id = Uuid::nil();
        let scope = CgroupScope::for_app(id);
        assert_eq!(scope.relative_path, "mord.slice/mord-000000000000.scope");
        assert_eq!(
            scope.full_path,
            PathBuf::from("/sys/fs/cgroup/mord.slice/mord-000000000000.scope")
        );
    }
}
