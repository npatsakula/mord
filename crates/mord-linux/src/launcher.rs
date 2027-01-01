use std::ffi::CString;
use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use mord_core::{AppTarget, DesktopSessionContext, LaunchSpec};

use crate::cgroup::{CgroupScope, format_pid_line};

/// Unix identity of the desktop user who invoked `mordd` over the IPC socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub username: Option<String>,
    pub home: Option<String>,
}

/// Extract the authenticated peer `(pid, uid, gid)` and supplementary groups from a
/// connected Linux Unix domain socket via `SO_PEERCRED`.
#[cfg(target_os = "linux")]
pub fn extract_peer_cred_raw(fd: std::os::fd::RawFd) -> Result<CallerIdentity> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("SO_PEERCRED failed");
    }

    let (username, home, groups) = lookup_user_details(cred.uid, cred.gid);
    Ok(CallerIdentity {
        pid: cred.pid.max(0) as u32,
        uid: cred.uid,
        gid: cred.gid,
        groups,
        username,
        home,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn extract_peer_cred_raw(_fd: i32) -> Result<CallerIdentity> {
    anyhow::bail!("SO_PEERCRED peer credential lookup is only supported on Linux")
}

#[cfg(target_os = "linux")]
fn lookup_user_details(uid: u32, gid: u32) -> (Option<String>, Option<String>, Vec<u32>) {
    use std::ffi::CStr;

    let mut buf = vec![0u8; 4096];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return (None, None, vec![gid]);
    }

    let pwd = unsafe { pwd.assume_init() };
    let username = if !pwd.pw_name.is_null() {
        unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_str()
            .ok()
            .map(ToString::to_string)
    } else {
        None
    };
    let home = if !pwd.pw_dir.is_null() {
        unsafe { CStr::from_ptr(pwd.pw_dir) }
            .to_str()
            .ok()
            .map(ToString::to_string)
    } else {
        None
    };

    let mut groups = vec![gid];
    if let Some(ref name) = username
        && let Ok(c_name) = CString::new(name.as_str())
    {
        let mut ngroups: libc::c_int = 32;
        let mut raw_groups: Vec<libc::gid_t> = vec![0; ngroups as usize];
        let mut grc = unsafe {
            libc::getgrouplist(
                c_name.as_ptr(),
                gid,
                raw_groups.as_mut_ptr(),
                &mut ngroups,
            )
        };
        if grc == -1 && ngroups > 0 {
            raw_groups.resize(ngroups as usize, 0);
            grc = unsafe {
                libc::getgrouplist(
                    c_name.as_ptr(),
                    gid,
                    raw_groups.as_mut_ptr(),
                    &mut ngroups,
                )
            };
        }
        if grc > 0 {
            raw_groups.truncate(ngroups as usize);
            groups = raw_groups;
        }
    }

    (username, home, groups)
}

/// Build a `std::process::Command` from a `LaunchSpec`, applying caller desktop session
/// variables (`WAYLAND_DISPLAY`, `DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, etc.),
/// `LaunchSpec` overrides, and Mord metadata environment variables.
pub fn build_command(spec: &LaunchSpec, resolv_conf_override: Option<&Path>) -> Result<Command> {
    build_command_with_session(spec, resolv_conf_override, None, None, false)
}

fn build_command_with_session(
    spec: &LaunchSpec,
    resolv_conf_override: Option<&Path>,
    caller: Option<&CallerIdentity>,
    session: Option<&DesktopSessionContext>,
    use_pre_exec_mount_ns: bool,
) -> Result<Command> {
    let (program, mut args) = match &spec.target {
        AppTarget::InstalledApp {
            executable,
            bundle_or_desktop_path,
            ..
        } => {
            if bundle_or_desktop_path.extension().and_then(|e| e.to_str()) == Some("desktop")
                && let Some((prog, desktop_args)) =
                    mord_core::apps::parse_desktop_exec_from_file(bundle_or_desktop_path)
            {
                (prog, desktop_args)
            } else {
                (executable.to_string_lossy().into_owned(), Vec::new())
            }
        }
        AppTarget::CustomCommand { program, args } => (program.clone(), args.clone()),
    };
    args.extend(spec.extra_args.clone());

    let mut cmd = if !use_pre_exec_mount_ns
        && let Some(resolv_path) = resolv_conf_override
    {
        // Non-root fallback: use a mount-only namespace (`unshare -m`) to bind-mount a private
        // `/etc/resolv.conf` while keeping Wayland, X11, PipeWire, D-Bus, and host networking intact.
        let mut wrapper = Command::new("sh");
        let escaped_resolv = shell_quote(&resolv_path.to_string_lossy());
        let mut exec_parts = vec![shell_quote(&program)];
        exec_parts.extend(args.iter().map(|a| shell_quote(a)));
        let script = format!(
            "mount --bind {escaped_resolv} /etc/resolv.conf 2>/dev/null || true; exec {}",
            exec_parts.join(" ")
        );
        wrapper.args([
            "-c",
            &format!("unshare -m -- sh -c {}", shell_quote(&script)),
        ]);
        wrapper
    } else {
        let mut c = Command::new(&program);
        c.args(&args);
        c
    };

    // Preserve the calling GNOME/KDE desktop session environment so GUI apps launched
    // by privileged `mordd` connect seamlessly to Wayland/X11/D-Bus/portals.
    if let Some(sess) = session {
        for (k, v) in sess.env_pairs() {
            cmd.env(k, v);
        }
    }
    if let Some(id) = caller {
        if let Some(ref user) = id.username {
            cmd.env("USER", user);
            cmd.env("LOGNAME", user);
        }
        if session.and_then(|s| s.home.as_ref()).is_none()
            && let Some(ref home) = id.home
        {
            cmd.env("HOME", home);
        }
    }

    if let Some(ref wd) = spec.working_dir {
        cmd.current_dir(wd);
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    match spec.effective_egress() {
        mord_core::EgressTarget::Interface { name } => {
            cmd.env("MORD_INTERFACE", name);
        }
        mord_core::EgressTarget::Proxy(proxy) => {
            let url = proxy.env_url();
            cmd.env("HTTP_PROXY", &url);
            cmd.env("HTTPS_PROXY", &url);
            cmd.env("ALL_PROXY", &url);
            cmd.env("http_proxy", &url);
            cmd.env("https_proxy", &url);
            cmd.env("all_proxy", &url);
            cmd.env("MORD_PROXY", proxy.redacted_url());
            if let Some(via) = proxy.via_interface {
                cmd.env("MORD_INTERFACE", via);
            }
        }
    }
    Ok(cmd)
}

/// Spawn the target application and attach it to the given cgroup v2 scope.
pub fn spawn_in_cgroup(
    spec: &LaunchSpec,
    scope: &CgroupScope,
    resolv_conf_override: Option<&Path>,
    resolved_dns: &[IpAddr],
) -> Result<u32> {
    spawn_in_cgroup_with_session(spec, scope, resolv_conf_override, resolved_dns, None, None)
}

/// Spawn the target application atomically inside the cgroup v2 scope:
/// - When running as root (`mordd`), enters the cgroup v2 scope, creates a private mount
///   namespace for `/etc/resolv.conf`, and drops privileges to `caller` (`setgroups`/`setgid`/`setuid`)
///   inside `pre_exec` BEFORE `exec` — zero packet leak race window and full GNOME/KDE session support.
pub fn spawn_in_cgroup_with_session(
    spec: &LaunchSpec,
    scope: &CgroupScope,
    resolv_conf_override: Option<&Path>,
    resolved_dns: &[IpAddr],
    caller: Option<&CallerIdentity>,
    session: Option<&DesktopSessionContext>,
) -> Result<u32> {
    let is_root = unsafe { libc::geteuid() } == 0;
    let use_pre_exec_mount_ns = cfg!(target_os = "linux") && is_root;

    let mut cmd = build_command_with_session(
        spec,
        resolv_conf_override,
        caller,
        session,
        use_pre_exec_mount_ns,
    )?;

    if !resolved_dns.is_empty() {
        let dns_list = resolved_dns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        cmd.env("MORD_DNS", dns_list);
    }

    // Pre-allocate all CStrings & buffers BEFORE fork so `pre_exec` is 100% async-signal-safe.
    let procs_cstr = CString::new(scope.procs_path().as_os_str().as_bytes())
        .context("invalid cgroup.procs path")?;
    #[cfg(target_os = "linux")]
    let resolv_cstr = resolv_conf_override
        .and_then(|p| CString::new(p.as_os_str().as_bytes()).ok());
    #[cfg(target_os = "linux")]
    let root_cstr = CString::new("/").expect("valid CString");
    #[cfg(target_os = "linux")]
    let etc_resolv_cstr = CString::new("/etc/resolv.conf").expect("valid CString");

    let drop_target: Option<(u32, u32, Vec<libc::gid_t>)> = caller
        .filter(|c| is_root && c.uid != 0)
        .map(|c| {
            let mut groups: Vec<libc::gid_t> = if c.groups.is_empty() {
                vec![c.gid as libc::gid_t]
            } else {
                c.groups.iter().map(|&g| g as libc::gid_t).collect()
            };
            if !groups.contains(&(c.gid as libc::gid_t)) {
                groups.push(c.gid as libc::gid_t);
            }
            (c.uid, c.gid, groups)
        });

    if is_root {
        unsafe {
            cmd.pre_exec(move || {
                // 1. Place caged app in its own session / process group.
                let _ = libc::setsid();

                // 2. Attach THIS child PID to `cgroup.procs` BEFORE `exec` (zero escape window).
                let fd = libc::open(procs_cstr.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd >= 0 {
                    let mut pid_buf = [0u8; 24];
                    let n = format_pid_line(libc::getpid(), &mut pid_buf);
                    let _ = libc::write(fd, pid_buf.as_ptr().cast(), n);
                    libc::close(fd);
                }

                // 3. Bind-mount per-app `/etc/resolv.conf` inside a private mount namespace
                //    while still root (works even when unprivileged userns is restricted).
                #[cfg(target_os = "linux")]
                if let Some(ref resolv_path) = resolv_cstr
                    && libc::unshare(libc::CLONE_NEWNS) == 0
                {
                    let _ = libc::mount(
                        std::ptr::null(),
                        root_cstr.as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    );
                    let _ = libc::mount(
                        resolv_path.as_ptr(),
                        etc_resolv_cstr.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    );
                }

                // 4. Drop privileges cleanly to the calling desktop user before `exec`.
                if let Some((uid, gid, ref groups)) = drop_target {
                    #[cfg(target_os = "linux")]
                    {
                        if libc::setgroups(groups.len(), groups.as_ptr()) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = groups;
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setuid(uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }

                Ok(())
            });
        }
    }

    let child = cmd
        .spawn()
        .with_context(|| format!("failed to launch `{}`", spec.display_name))?;
    let pid = child.id();

    if !is_root && let Err(err) = scope.attach_pid(pid) {
        tracing::warn!(pid, error = %err, "could not attach PID to cgroup v2 scope");
    }

    Ok(pid)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mord_core::{DnsConfig, EgressTarget};

    #[test]
    fn test_build_command_forwards_desktop_session_and_user_env() {
        let mut spec = LaunchSpec {
            display_name: "Test App".into(),
            target: AppTarget::CustomCommand {
                program: "/usr/bin/env".into(),
                args: vec![],
            },
            extra_args: vec![],
            working_dir: None,
            env: std::collections::BTreeMap::new(),
            interface: "wg0".into(),
            egress: Some(EgressTarget::Interface { name: "wg0".into() }),
            connection_id: None,
            connection_name: None,
            dns: DnsConfig::InterfaceDefault,
            kill_switch: true,
            routes: vec![],
            start_sealed: false,
            profile_id: None,
        };
        spec.env.insert("CUSTOM_FLAG".into(), "1".into());

        let session = DesktopSessionContext {
            wayland_display: Some("wayland-0".into()),
            display: Some(":0".into()),
            xdg_runtime_dir: Some("/run/user/1000".into()),
            dbus_session_bus_address: Some("unix:path=/run/user/1000/bus".into()),
            xdg_current_desktop: Some("GNOME".into()),
            xdg_session_type: Some("wayland".into()),
            xauthority: None,
            home: Some("/home/mrpink".into()),
            path: None,
            lang: Some("en_US.UTF-8".into()),
        };
        let caller = CallerIdentity {
            pid: 999,
            uid: 1000,
            gid: 1000,
            groups: vec![1000, 998],
            username: Some("mrpink".into()),
            home: Some("/home/mrpink".into()),
        };

        let cmd = build_command_with_session(&spec, None, Some(&caller), Some(&session), true)
            .expect("build command");
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_string_lossy().into_owned(), v?.to_string_lossy().into_owned())))
            .collect();

        assert_eq!(envs.get("WAYLAND_DISPLAY").map(String::as_str), Some("wayland-0"));
        assert_eq!(envs.get("DISPLAY").map(String::as_str), Some(":0"));
        assert_eq!(envs.get("XDG_CURRENT_DESKTOP").map(String::as_str), Some("GNOME"));
        assert_eq!(envs.get("USER").map(String::as_str), Some("mrpink"));
        assert_eq!(envs.get("MORD_INTERFACE").map(String::as_str), Some("wg0"));
        assert_eq!(envs.get("CUSTOM_FLAG").map(String::as_str), Some("1"));
    }
}
