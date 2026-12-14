//! Hardened service unit generators (`systemd --user` on Linux, `launchd` LaunchAgent on macOS)
//! and atomic `0600` file persistence helper.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Service direction role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceRole {
    Recv,
    Send,
}

impl ServiceRole {
    pub const fn as_subcommand(self) -> &'static str {
        match self {
            Self::Recv => "recv",
            Self::Send => "send",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Recv => "AudioBridge Encrypted Audio Receiver (AB01)",
            Self::Send => "AudioBridge Encrypted Audio Sender (AB01)",
        }
    }

    pub const fn default_launchd_label(self) -> &'static str {
        match self {
            Self::Recv => "com.audiobridge.recv",
            Self::Send => "com.audiobridge.send",
        }
    }
}

impl fmt::Display for ServiceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_subcommand())
    }
}

/// Errors returned while validating service parameters or writing unit files.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("invalid {field}: {reason}")]
    InvalidInput {
        field: &'static str,
        reason: &'static str,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates a path for safe interpolation into systemd unit files.
/// Rejects empty strings, newlines, control characters, quotes, and shell metacharacters.
pub fn validate_systemd_path(value: &str, field: &'static str) -> Result<(), ServiceError> {
    if value.is_empty() || value.len() > 512 {
        return Err(ServiceError::InvalidInput {
            field,
            reason: "must be 1..=512 characters",
        });
    }
    if value.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || matches!(
                b,
                b'"' | b'\'' | b';' | b'`' | b'$' | b'\\' | b'<' | b'>' | b'|' | b'&'
            )
    }) {
        return Err(ServiceError::InvalidInput {
            field,
            reason: "contains forbidden control, quote, or shell metacharacters",
        });
    }
    Ok(())
}

/// Validates a path or string for safe interpolation into a macOS XML plist.
pub fn validate_plist_string(value: &str, field: &'static str) -> Result<(), ServiceError> {
    validate_systemd_path(value, field)?;
    if value.contains("..") {
        return Err(ServiceError::InvalidInput {
            field,
            reason: "must not contain path traversal '..'",
        });
    }
    Ok(())
}

/// Validates a reverse-DNS launchd label (`^[A-Za-z0-9._-]{1,128}$`).
pub fn validate_launchd_label(label: &str) -> Result<(), ServiceError> {
    if label.is_empty() || label.len() > 128 || label.contains("..") {
        return Err(ServiceError::InvalidInput {
            field: "label",
            reason: "must be 1..=128 characters without '..'",
        });
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ServiceError::InvalidInput {
            field: "label",
            reason: "must match ^[A-Za-z0-9._-]+$",
        });
    }
    Ok(())
}

/// Renders a hardened `systemd --user` service unit matching `docs/SECURITY.md`.
pub fn render_systemd_unit(
    role: ServiceRole,
    bin_path: &str,
    config_path: &str,
) -> Result<String, ServiceError> {
    validate_systemd_path(bin_path, "bin")?;
    validate_systemd_path(config_path, "config")?;

    let config_dir = Path::new(config_path)
        .parent()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("%h/.config/audiobridge");
    validate_systemd_path(config_dir, "config_dir")?;

    Ok(format!(
        "[Unit]\n\
Description={desc}\n\
Documentation=https://github.com/khoing0810/audiobridge\n\
After=pipewire.service pipewire-pulse.service network-online.target\n\
Wants=pipewire.service\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={bin_path} {subcmd} --config {config_path}\n\
Restart=on-failure\n\
RestartSec=3\n\
UMask=0077\n\
\n\
# Hardening (zero sudo, user-space sandboxing)\n\
NoNewPrivileges=yes\n\
PrivateTmp=yes\n\
ProtectSystem=strict\n\
ProtectHome=read-only\n\
ReadOnlyPaths={config_dir}\n\
ProtectControlGroups=yes\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
RestrictAddressFamilies=AF_INET AF_UNIX\n\
RestrictNamespaces=yes\n\
RestrictRealtime=no\n\
RestrictSUIDSGID=yes\n\
LockPersonality=yes\n\
MemoryDenyWriteExecute=yes\n\
SystemCallArchitectures=native\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        desc = role.description(),
        subcmd = role.as_subcommand(),
    ))
}

/// Renders a hardened macOS `launchd` LaunchAgent plist.
pub fn render_launchd_plist(
    role: ServiceRole,
    bin_path: &str,
    config_path: &str,
    label: Option<&str>,
) -> Result<String, ServiceError> {
    validate_plist_string(bin_path, "bin")?;
    validate_plist_string(config_path, "config")?;
    let effective_label = label.unwrap_or_else(|| role.default_launchd_label());
    validate_launchd_label(effective_label)?;

    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
    <key>Label</key>\n\
    <string>{effective_label}</string>\n\
    <key>ProgramArguments</key>\n\
    <array>\n\
        <string>{bin_path}</string>\n\
        <string>{subcmd}</string>\n\
        <string>--config</string>\n\
        <string>{config_path}</string>\n\
    </array>\n\
    <key>RunAtLoad</key>\n\
    <true/>\n\
    <key>KeepAlive</key>\n\
    <dict>\n\
        <key>SuccessfulExit</key>\n\
        <false/>\n\
    </dict>\n\
    <key>ProcessType</key>\n\
    <string>Interactive</string>\n\
    <key>Umask</key>\n\
    <integer>63</integer>\n\
</dict>\n\
</plist>\n",
        subcmd = role.as_subcommand(),
    ))
}

/// Atomically writes `content` to `path` with strict `0600` permissions on Unix.
pub fn write_file_atomic_0600(path: impl AsRef<Path>, content: &str) -> Result<(), ServiceError> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("audiobridge.out");
    let tmp_path = parent.join(format!(".{base}.{pid}.{nanos:x}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServiceError::Io(err));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_unit_contains_hardening_directives() {
        let unit = render_systemd_unit(
            ServiceRole::Recv,
            "%h/.local/bin/audiobridge",
            "%h/.config/audiobridge/receiver.toml",
        )
        .expect("render systemd unit");
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("PrivateTmp=yes"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("RestrictAddressFamilies=AF_INET AF_UNIX"));
        assert!(unit.contains("LockPersonality=yes"));
        assert!(unit.contains("MemoryDenyWriteExecute=yes"));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains(
            "ExecStart=%h/.local/bin/audiobridge recv --config %h/.config/audiobridge/receiver.toml"
        ));
    }

    #[test]
    fn systemd_unit_rejects_newline_and_shell_injection() {
        assert!(render_systemd_unit(
            ServiceRole::Recv,
            "/usr/bin/audiobridge\nExecStartPost=/bin/sh",
            "/tmp/receiver.toml",
        )
        .is_err());
        assert!(render_systemd_unit(
            ServiceRole::Send,
            "/usr/bin/audiobridge",
            "/tmp/sender.toml;rm -rf /",
        )
        .is_err());
    }

    #[test]
    fn launchd_plist_renders_and_rejects_xml_injection() {
        let plist = render_launchd_plist(
            ServiceRole::Send,
            "/usr/local/bin/audiobridge",
            "/Users/alice/.config/audiobridge/sender.toml",
            None,
        )
        .expect("render plist");
        assert!(plist.contains("<string>com.audiobridge.send</string>"));
        assert!(plist.contains("<integer>63</integer>"));

        assert!(render_launchd_plist(
            ServiceRole::Recv,
            "/usr/local/bin/audiobridge",
            "/tmp/bad</string><key>Evil</key>",
            None,
        )
        .is_err());
    }
}
