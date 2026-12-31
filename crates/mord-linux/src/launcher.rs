use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use mord_core::{AppTarget, LaunchSpec};

use crate::cgroup::CgroupScope;

/// Build a `std::process::Command` from a `LaunchSpec`, ready to be attached to a
/// Linux cgroup v2 scope and optionally isolated with a private `/etc/resolv.conf`.
pub fn build_command(spec: &LaunchSpec, resolv_conf_override: Option<&Path>) -> Result<Command> {
    let (program, mut args) = match &spec.target {
        AppTarget::InstalledApp { executable, .. } => {
            (executable.to_string_lossy().into_owned(), Vec::new())
        }
        AppTarget::CustomCommand { program, args } => (program.clone(), args.clone()),
    };
    args.extend(spec.extra_args.clone());

    let mut cmd = if let Some(resolv_path) = resolv_conf_override {
        // Use a mount-only namespace (`unshare -m`) to bind-mount a private `/etc/resolv.conf`
        // while keeping Wayland, X11, PipeWire, D-Bus, and host networking intact.
        let mut wrapper = Command::new("sh");
        let escaped_resolv = shell_quote(&resolv_path.to_string_lossy());
        let mut exec_parts = vec![shell_quote(&program)];
        exec_parts.extend(args.iter().map(|a| shell_quote(a)));
        let script = format!(
            "mount --bind {escaped_resolv} /etc/resolv.conf 2>/dev/null || true; exec {}",
            exec_parts.join(" ")
        );
        wrapper.args(["-c", &format!("unshare -m -- sh -c {}", shell_quote(&script))]);
        wrapper
    } else {
        let mut c = Command::new(&program);
        c.args(&args);
        c
    };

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
    let mut cmd = build_command(spec, resolv_conf_override)?;
    if !resolved_dns.is_empty() {
        let dns_list = resolved_dns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        cmd.env("MORD_DNS", dns_list);
    }

    let child = cmd
        .spawn()
        .with_context(|| format!("failed to launch `{}`", spec.display_name))?;
    let pid = child.id();

    if let Err(err) = scope.attach_pid(pid) {
        tracing::warn!(pid, error = %err, "could not attach PID to cgroup v2 scope");
    }

    Ok(pid)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
