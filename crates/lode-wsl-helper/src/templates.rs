//! Systemd unit, `wsl.conf`, and uninstall script templates.

use std::path::Path;

use lode_core::{LodeError, Result};
use lode_ipc::wsl::{validate_distro_name, validate_linux_path};

const HELPER_MARKER: &str = "lode-wsl-helper";

fn validate_unit_field(name: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(LodeError::Other(format!("{name} cannot be empty")));
    }
    if value.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(LodeError::Other(format!(
            "{name} contains forbidden control character"
        )));
    }
    Ok(())
}

fn validate_systemd_user(user: &str) -> Result<()> {
    if user.is_empty()
        || user == "."
        || user == ".."
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(LodeError::Other(format!(
            "invalid systemd user '{user}' (expected non-empty ASCII [A-Za-z0-9._-])"
        )));
    }
    Ok(())
}

fn quote_systemd_arg(arg: &str) -> String {
    let escaped_pct = arg.replace('%', "%%");
    if escaped_pct
        .bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'\\'))
    {
        let escaped = escaped_pct.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        escaped_pct
    }
}

fn quote_posix_sh(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Renders a hardened systemd unit file for running `lode-wsl-helper` inside WSL2.
#[allow(clippy::too_many_arguments)]
pub fn render_systemd_unit(
    distro: &str,
    bin_path: &str,
    token_file: &str,
    host: &str,
    port: u16,
    user: &str,
    roots: &[String],
    cursor_file: Option<&str>,
) -> Result<String> {
    validate_distro_name(distro)?;
    validate_unit_field("bin_path", bin_path)?;
    if bin_path.trim_start().starts_with(['+', '-', '@', '!']) {
        return Err(LodeError::Other(
            "bin_path cannot start with systemd ExecStart prefix (+, -, @, !)".into(),
        ));
    }
    validate_unit_field("token_file", token_file)?;
    validate_unit_field("host", host)?;
    validate_systemd_user(user)?;
    if port == 0 {
        return Err(LodeError::Other("port cannot be 0".into()));
    }
    if roots.is_empty() {
        return Err(LodeError::Other(
            "at least one root directory is required".into(),
        ));
    }
    for root in roots {
        validate_linux_path(root)?;
    }

    let mut exec_start = format!(
        "{} --distro {} --token-file {} --host {} --port {port}",
        quote_systemd_arg(bin_path),
        quote_systemd_arg(distro),
        quote_systemd_arg(token_file),
        quote_systemd_arg(host),
    );
    for root in roots {
        exec_start.push_str(" --root ");
        exec_start.push_str(&quote_systemd_arg(root));
    }

    let mut read_write_line = String::new();
    if let Some(cf) = cursor_file {
        validate_linux_path(cf)?;
        exec_start.push_str(" --cursor-file ");
        exec_start.push_str(&quote_systemd_arg(cf));
        let rw_target = Path::new(cf)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .and_then(|p| p.to_str())
            .unwrap_or(cf);
        read_write_line = format!("ReadWritePaths={}\n", quote_systemd_arg(rw_target));
    }

    Ok(format!(
        "[Unit]\n\
         Description=Lode WSL2 Helper ({distro})\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         User={user}\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         PrivateTmp=yes\n\
         {read_write_line}\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

fn parse_section_header(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('[')?;
    let end = rest.find(']')?;
    let name = rest[..end].trim();
    let trailing = rest[end + 1..].trim();
    if trailing.is_empty() || trailing.starts_with('#') || trailing.starts_with(';') {
        Some(name)
    } else {
        None
    }
}

fn parse_command_key(line: &str) -> Option<&str> {
    let (key, val) = line.split_once('=')?;
    if key.trim().eq_ignore_ascii_case("command") {
        Some(val.trim())
    } else {
        None
    }
}

fn split_boot_commands(rhs: &str) -> Vec<String> {
    rhs.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Idempotently adds or updates the `lode-wsl-helper` boot command in `/etc/wsl.conf`,
/// preserving unrelated `[sections]`, keys, comments, and existing boot commands.
pub fn add_wsl_conf_entry(existing: &str, command: &str) -> Result<String> {
    if command.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(LodeError::Other(
            "wsl.conf boot command contains forbidden control character".into(),
        ));
    }
    let cmd = command.trim();
    if cmd.is_empty() {
        return Err(LodeError::Other(
            "wsl.conf boot command cannot be empty".into(),
        ));
    }
    let mut lines: Vec<String> = existing.lines().map(ToOwned::to_owned).collect();

    let mut boot_start: Option<usize> = None;
    let mut boot_end: usize = lines.len();
    for (idx, line) in lines.iter().enumerate() {
        if let Some(sec) = parse_section_header(line) {
            if sec.eq_ignore_ascii_case("boot") && boot_start.is_none() {
                boot_start = Some(idx);
            } else if boot_start.is_some() {
                boot_end = idx;
                break;
            }
        }
    }

    match boot_start {
        Some(start) => {
            let mut cmd_line_idx: Option<usize> = None;
            for (idx, line) in lines.iter().enumerate().take(boot_end).skip(start + 1) {
                if parse_command_key(line).is_some() {
                    cmd_line_idx = Some(idx);
                    break;
                }
            }
            if let Some(idx) = cmd_line_idx {
                let rhs = parse_command_key(&lines[idx]).unwrap_or("");
                let mut parts = split_boot_commands(rhs);
                if let Some(existing_idx) = parts.iter().position(|p| p.contains(HELPER_MARKER)) {
                    parts[existing_idx] = cmd.to_owned();
                } else if !parts.iter().any(|p| p == cmd) {
                    parts.push(cmd.to_owned());
                }
                lines[idx] = format!("command = {}", parts.join("; "));
            } else {
                // Insert before trailing blank lines at the end of `[boot]`.
                let mut insert_at = boot_end;
                while insert_at > start + 1 && lines[insert_at - 1].trim().is_empty() {
                    insert_at -= 1;
                }
                lines.insert(insert_at, format!("command = {cmd}"));
            }
        }
        None => {
            if !lines.is_empty() && !lines.last().is_some_and(|l| l.trim().is_empty()) {
                lines.push(String::new());
            }
            lines.push("[boot]".into());
            lines.push(format!("command = {cmd}"));
        }
    }

    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

/// Removes the `lode-wsl-helper` boot command from `/etc/wsl.conf`, preserving
/// unrelated sections, keys, and any other `;`-separated boot commands.
pub fn remove_wsl_conf_entry(existing: &str) -> String {
    let mut lines: Vec<String> = existing.lines().map(ToOwned::to_owned).collect();

    let mut boot_start: Option<usize> = None;
    let mut boot_end: usize = lines.len();
    for (idx, line) in lines.iter().enumerate() {
        if let Some(sec) = parse_section_header(line) {
            if sec.eq_ignore_ascii_case("boot") && boot_start.is_none() {
                boot_start = Some(idx);
            } else if boot_start.is_some() {
                boot_end = idx;
                break;
            }
        }
    }

    if let Some(start) = boot_start {
        let mut remove_idx: Option<usize> = None;
        for (idx, line) in lines.iter().enumerate().take(boot_end).skip(start + 1) {
            if let Some(rhs) = parse_command_key(line) {
                let parts: Vec<String> = split_boot_commands(rhs)
                    .into_iter()
                    .filter(|p| !p.contains(HELPER_MARKER))
                    .collect();
                if parts.is_empty() {
                    remove_idx = Some(idx);
                } else {
                    lines[idx] = format!("command = {}", parts.join("; "));
                }
                break;
            }
        }

        if let Some(idx) = remove_idx {
            lines.remove(idx);
            boot_end -= 1;
            let section_empty = lines[start + 1..boot_end]
                .iter()
                .all(|l| l.trim().is_empty());
            if section_empty {
                lines.drain(start..boot_end);
                while start > 0 && start == lines.len() && lines[start - 1].trim().is_empty() {
                    lines.pop();
                }
            }
        }
    }

    while lines.first().is_some_and(|l| l.trim().is_empty()) && existing.lines().next().is_some() {
        if existing.lines().next().is_some_and(|l| l.trim().is_empty()) {
            break;
        }
        lines.remove(0);
    }

    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Renders a POSIX `/bin/sh` uninstall script that stops/disables the systemd
/// service (if present) and removes the helper binary, token, cursor, and unit files.
pub fn render_uninstall_script(
    bin_path: &str,
    token_file: &str,
    cursor_file: &str,
    unit_path: &str,
) -> Result<String> {
    validate_unit_field("bin_path", bin_path)?;
    validate_unit_field("token_file", token_file)?;
    validate_unit_field("cursor_file", cursor_file)?;
    validate_unit_field("unit_path", unit_path)?;

    let unit_name = Path::new(unit_path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("lode-wsl-helper.service");

    let q_unit_name = quote_posix_sh(unit_name);
    let q_unit_path = quote_posix_sh(unit_path);
    let q_bin = quote_posix_sh(bin_path);
    let q_token = quote_posix_sh(token_file);
    let q_cursor = quote_posix_sh(cursor_file);

    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         \n\
         if command -v systemctl >/dev/null 2>&1; then\n\
             systemctl disable --now -- {q_unit_name} >/dev/null 2>&1 || true\n\
         fi\n\
         \n\
         rm -f -- {q_unit_path} {q_bin} {q_token} {q_cursor}\n\
         \n\
         if command -v systemctl >/dev/null 2>&1; then\n\
             systemctl daemon-reload >/dev/null 2>&1 || true\n\
         fi\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_unit_contains_hardening_and_validates_inputs() {
        let roots = vec!["/home/alice/docs".to_owned(), "/var/data/a'b".to_owned()];
        let unit = render_systemd_unit(
            "Ubuntu-24.04",
            "/usr/local/bin/lode-wsl-helper",
            "/etc/lode/token",
            "127.0.0.1",
            47391,
            "alice",
            &roots,
            Some("/var/lib/lode/cursor.json"),
        )
        .unwrap();
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("PrivateTmp=yes"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("User=alice"));
        assert!(unit.contains("Ubuntu-24.04"));
        assert!(unit.contains("--root /home/alice/docs"));
        assert!(unit.contains("--root \"/var/data/a'b\""));
        assert!(unit.contains("--cursor-file /var/lib/lode/cursor.json"));
        assert!(unit.contains("ReadWritePaths=/var/lib/lode"));

        // Rejects empty roots or invalid root paths
        assert!(
            render_systemd_unit(
                "Ubuntu",
                "/usr/local/bin/lode-wsl-helper",
                "/etc/lode/token",
                "127.0.0.1",
                47391,
                "alice",
                &[],
                None,
            )
            .is_err()
        );
        assert!(
            render_systemd_unit(
                "Ubuntu",
                "/usr/local/bin/lode-wsl-helper",
                "/etc/lode/token",
                "127.0.0.1",
                47391,
                "alice",
                &["relative/path".to_owned()],
                None,
            )
            .is_err()
        );

        // Rejects bad distro and bad user
        assert!(
            render_systemd_unit(
                "../evil",
                "/usr/local/bin/lode-wsl-helper",
                "/etc/lode/token",
                "127.0.0.1",
                47391,
                "alice",
                &roots,
                None,
            )
            .is_err()
        );
        for bad_user in ["alice\nRoot=yes", "alice bob", "root/wheel", ".", "..", ""] {
            assert!(
                render_systemd_unit(
                    "Ubuntu",
                    "/usr/local/bin/lode-wsl-helper",
                    "/etc/lode/token",
                    "127.0.0.1",
                    47391,
                    bad_user,
                    &roots,
                    None,
                )
                .is_err(),
                "expected user '{bad_user}' to be rejected"
            );
        }

        // Rejects leading ExecStart prefix chars on bin_path
        for prefix in ["+", "-", "@", "!", "  +"] {
            let bad_bin = format!("{prefix}/usr/local/bin/lode-wsl-helper");
            assert!(
                render_systemd_unit(
                    "Ubuntu",
                    &bad_bin,
                    "/etc/lode/token",
                    "127.0.0.1",
                    47391,
                    "alice",
                    &roots,
                    None,
                )
                .is_err(),
                "expected bin_path '{bad_bin}' to be rejected"
            );
        }
    }

    #[test]
    fn systemd_unit_escapes_percent_and_quotes_single_quote() {
        let unit = render_systemd_unit(
            "Ubuntu",
            "/opt/100%bin/lode-wsl-helper",
            "/etc/lode/tok%n",
            "127.0.0.1",
            47391,
            "alice",
            &[
                "/home/alice/100%20docs".to_owned(),
                "/home/alice/it's".to_owned(),
            ],
            None,
        )
        .unwrap();
        assert!(unit.contains("/opt/100%%bin/lode-wsl-helper"));
        assert!(unit.contains("/etc/lode/tok%%n"));
        assert!(unit.contains("--root /home/alice/100%%20docs"));
        assert!(unit.contains("--root \"/home/alice/it's\""));
    }

    #[test]
    fn wsl_conf_add_remove_idempotent_and_preserves_other_sections() {
        let base =
            "[automount]\nenabled = true\n\n[boot]\nsystemd = true\n\n[user]\ndefault = alice\n";
        let cmd = "/usr/local/bin/lode-wsl-helper --distro Ubuntu --token-file /etc/lode/token --host 127.0.0.1 --port 47391";

        let once = add_wsl_conf_entry(base, cmd).unwrap();
        let twice = add_wsl_conf_entry(&once, cmd).unwrap();
        assert_eq!(once, twice);
        assert!(once.contains("[automount]\nenabled = true"));
        assert!(once.contains("systemd = true"));
        assert!(once.contains("[user]\ndefault = alice"));
        assert!(once.contains(cmd));

        let removed = remove_wsl_conf_entry(&once);
        assert!(removed.contains("[automount]\nenabled = true"));
        assert!(removed.contains("systemd = true"));
        assert!(removed.contains("[user]\ndefault = alice"));
        assert!(!removed.contains("lode-wsl-helper"));

        // Preserves unrelated existing boot command
        let with_other = "[boot]\ncommand = /usr/local/bin/other-init\n";
        let merged = add_wsl_conf_entry(with_other, cmd).unwrap();
        assert_eq!(merged, add_wsl_conf_entry(&merged, cmd).unwrap());
        assert!(merged.contains("/usr/local/bin/other-init"));
        assert!(merged.contains(cmd));

        let cleaned = remove_wsl_conf_entry(&merged);
        assert!(cleaned.contains("/usr/local/bin/other-init"));
        assert!(!cleaned.contains("lode-wsl-helper"));

        // Adding to empty wsl.conf and removing cleans up `[boot]`
        let from_empty = add_wsl_conf_entry("", cmd).unwrap();
        assert_eq!(from_empty, add_wsl_conf_entry(&from_empty, cmd).unwrap());
        assert_eq!(remove_wsl_conf_entry(&from_empty), "");

        // Handles inline comment on `[boot] # comment`
        let commented = "[boot] # inline comment\nsystemd = true\n";
        let with_comment = add_wsl_conf_entry(commented, cmd).unwrap();
        assert_eq!(with_comment.matches("[boot]").count(), 1);
        assert!(with_comment.contains("[boot] # inline comment\nsystemd = true"));
        assert!(with_comment.contains(&format!("command = {cmd}")));

        // Rejects control characters in command
        assert!(add_wsl_conf_entry("", "cmd\nevil = 1").is_err());
        assert!(add_wsl_conf_entry("", "cmd\revil").is_err());
        assert!(add_wsl_conf_entry("", "   ").is_err());
    }

    #[test]
    fn uninstall_script_quotes_paths_and_uses_strict_sh() {
        let script = render_uninstall_script(
            "/usr/local/bin/lode-wsl-helper",
            "/etc/lode/token",
            "/var/lib/lode/cursor.json",
            "/etc/systemd/system/lode-wsl-helper.service",
        )
        .unwrap();
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains("set -eu"));
        assert!(script.contains("systemctl disable --now -- 'lode-wsl-helper.service'"));
        assert!(script.contains("'/etc/lode/token'"));
        assert!(script.contains("'/var/lib/lode/cursor.json'"));

        assert!(render_uninstall_script("", "/etc/lode/token", "/c", "/u").is_err());
        assert!(render_uninstall_script("/b", "/t\0x", "/c", "/u").is_err());
    }
}
