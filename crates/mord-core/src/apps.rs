use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::model::InstalledApp;

/// Discover installed GUI applications on macOS (`.app` bundles) or Linux (`.desktop` entries).
pub fn discover_installed_apps() -> Vec<InstalledApp> {
    #[cfg(target_os = "macos")]
    {
        discover_macos_apps()
    }

    #[cfg(target_os = "linux")]
    {
        discover_linux_desktop_apps()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
fn discover_macos_apps() -> Vec<InstalledApp> {
    let mut roots = vec![
        PathBuf::from("/Applications"),
        PathBuf::from("/System/Applications"),
    ];
    if let Ok(home) = std::env::var("HOME") {
        roots.push(PathBuf::from(home).join("Applications"));
    }

    let mut seen: BTreeMap<String, InstalledApp> = BTreeMap::new();
    for root in roots {
        scan_macos_dir(&root, 0, &mut seen);
    }
    seen.into_values().collect()
}

#[cfg(target_os = "macos")]
fn scan_macos_dir(dir: &Path, depth: usize, out: &mut BTreeMap<String, InstalledApp>) {
    if depth > 1 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("app") {
            if let Some(app) = parse_macos_app_bundle(&path) {
                let key = app.name.to_ascii_lowercase();
                out.entry(key).or_insert(app);
            }
        } else if path.is_dir() && depth == 0 {
            scan_macos_dir(&path, depth + 1, out);
        }
    }
}

#[cfg(target_os = "macos")]
fn parse_macos_app_bundle(bundle: &Path) -> Option<InstalledApp> {
    let plist_path = bundle.join("Contents/Info.plist");
    let fallback_name = bundle.file_stem()?.to_string_lossy().into_owned();

    let dict = plist::Value::from_file(&plist_path)
        .ok()
        .and_then(|v| v.into_dictionary());

    let name = dict
        .as_ref()
        .and_then(|d| {
            d.get("CFBundleDisplayName")
                .or_else(|| d.get("CFBundleName"))
                .and_then(|v| v.as_string())
                .map(ToString::to_string)
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback_name.clone());

    let identifier = dict
        .as_ref()
        .and_then(|d| d.get("CFBundleIdentifier").and_then(|v| v.as_string()))
        .map(ToString::to_string)
        .unwrap_or_else(|| fallback_name.clone());

    let exec_name = dict
        .as_ref()
        .and_then(|d| d.get("CFBundleExecutable").and_then(|v| v.as_string()))
        .map(ToString::to_string)
        .unwrap_or_else(|| fallback_name.clone());

    let executable = bundle.join("Contents/MacOS").join(exec_name);
    let category = dict
        .as_ref()
        .and_then(|d| d.get("LSApplicationCategoryType").and_then(|v| v.as_string()))
        .map(|s| vec![s.trim_start_matches("public.app-category.").to_string()])
        .unwrap_or_default();

    Some(InstalledApp {
        name,
        identifier,
        executable,
        bundle_or_desktop_path: bundle.to_path_buf(),
        categories: category,
        description: None,
    })
}

#[cfg(target_os = "linux")]
fn discover_linux_desktop_apps() -> Vec<InstalledApp> {
    let mut dirs = vec![
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ];
    if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(home);
        dirs.push(h.join(".local/share/applications"));
        dirs.push(h.join(".local/share/flatpak/exports/share/applications"));
    }

    let mut seen: BTreeMap<String, InstalledApp> = BTreeMap::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&path)
                && let Some(app) = parse_desktop_entry(&path, &content)
            {
                let key = app.name.to_ascii_lowercase();
                seen.entry(key).or_insert(app);
            }
        }
    }

    seen.into_values().collect()
}

/// Parse an XDG `.desktop` entry (used on Linux GNOME & KDE).
pub fn parse_desktop_entry(path: &Path, content: &str) -> Option<InstalledApp> {
    let mut in_desktop_entry = false;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut categories: Vec<String> = Vec::new();
    let mut entry_type: Option<String> = None;
    let mut hidden = false;
    let mut no_display = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "Type" => entry_type = Some(v.trim().to_string()),
            "Name" => {
                if name.is_none() {
                    name = Some(v.trim().to_string());
                }
            }
            "Exec" => exec = Some(v.trim().to_string()),
            "Comment" => {
                if comment.is_none() {
                    comment = Some(v.trim().to_string());
                }
            }
            "Categories" => {
                categories = v
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
            }
            "Hidden" => hidden = v.trim().eq_ignore_ascii_case("true"),
            "NoDisplay" => no_display = v.trim().eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if hidden || no_display || entry_type.as_deref() != Some("Application") {
        return None;
    }

    let name = name?;
    let exec_raw = exec?;
    let (program, _args) = parse_desktop_exec_line(&exec_raw)?;
    let executable = PathBuf::from(program);
    let identifier = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.clone());

    Some(InstalledApp {
        name,
        identifier,
        executable,
        bundle_or_desktop_path: path.to_path_buf(),
        categories,
        description: comment,
    })
}

/// Parse an XDG `.desktop` file's `Exec=` line into `(program, args)`, handling quoted paths,
/// XDG `%` field codes, and Flatpak `@@u`/`@@` file-forwarding markers.
pub fn parse_desktop_exec_from_file(desktop_path: &Path) -> Option<(String, Vec<String>)> {
    let content = std::fs::read_to_string(desktop_path).ok()?;
    let mut in_desktop_entry = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == "Exec"
        {
            return parse_desktop_exec_line(v.trim());
        }
    }
    None
}

/// Split an XDG `Exec=` string into `(program, args)`, stripping `%` field codes and Flatpak `@@` markers.
pub fn parse_desktop_exec_line(exec: &str) -> Option<(String, Vec<String>)> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes: Option<char> = None;
    let mut chars = exec.chars().peekable();

    while let Some(c) = chars.next() {
        match in_quotes {
            Some(q) if c == q => {
                in_quotes = None;
            }
            Some(_) if c == '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            Some(_) => current.push(c),
            None if c == '"' || c == '\'' => {
                in_quotes = Some(c);
            }
            None if c == '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            None if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    let cleaned: Vec<String> = tokens
        .into_iter()
        .filter(|tok| {
            !matches!(
                tok.as_str(),
                "%f" | "%F"
                    | "%u"
                    | "%U"
                    | "%d"
                    | "%D"
                    | "%n"
                    | "%N"
                    | "%i"
                    | "%c"
                    | "%k"
                    | "%v"
                    | "%m"
                    | "@@u"
                    | "@@"
            )
        })
        .collect();

    let mut iter = cleaned.into_iter();
    let program = iter.next()?;
    let args: Vec<String> = iter.collect();
    Some((program, args))
}

/// Remove XDG Desktop Entry Spec `%` field codes (`%u`, `%U`, `%f`, `%F`, etc.).
pub fn strip_desktop_field_codes(exec: &str) -> String {
    match parse_desktop_exec_line(exec) {
        Some((prog, args)) if args.is_empty() => prog,
        Some((prog, args)) => format!("{prog} {}", args.join(" ")),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_desktop_entry() {
        let content = r#"
[Desktop Entry]
Type=Application
Name=Firefox Web Browser
Comment=Browse the World Wide Web
Exec=/usr/bin/firefox %u
Categories=Network;WebBrowser;
NoDisplay=false
"#;
        let app = parse_desktop_entry(Path::new("/usr/share/applications/firefox.desktop"), content)
            .expect("should parse firefox desktop entry");
        assert_eq!(app.name, "Firefox Web Browser");
        assert_eq!(app.identifier, "firefox");
        assert_eq!(app.executable, PathBuf::from("/usr/bin/firefox"));
        assert_eq!(app.categories, vec!["Network", "WebBrowser"]);
    }

    #[test]
    fn test_skips_nodisplay() {
        let content = "[Desktop Entry]\nType=Application\nName=Hidden\nExec=/bin/true\nNoDisplay=true\n";
        assert!(parse_desktop_entry(Path::new("/tmp/h.desktop"), content).is_none());
    }

    #[test]
    fn test_parse_flatpak_and_quoted_desktop_exec() {
        let (prog, args) = parse_desktop_exec_line(
            "/usr/bin/flatpak run --branch=stable --arch=x86_64 org.mozilla.firefox @@u %u @@",
        )
        .unwrap();
        assert_eq!(prog, "/usr/bin/flatpak");
        assert_eq!(
            args,
            vec!["run", "--branch=stable", "--arch=x86_64", "org.mozilla.firefox"]
        );

        let (qprog, qargs) = parse_desktop_exec_line("\"/opt/My App/my-app\" --ozone-platform=wayland %U").unwrap();
        assert_eq!(qprog, "/opt/My App/my-app");
        assert_eq!(qargs, vec!["--ozone-platform=wayland"]);
    }
}
