//! Restrict permissions on written security artifacts (reports).

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

/// Best-effort owner-only permissions after creating a sensitive report.
///
/// On Unix: `0600`. On Windows: no-op (document ACL in runbook / SecurityPlan).
pub fn protect_report_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)
            .with_context(|| format!("set 0600 on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        // Windows ACL restriction requires elevated icacls; operators should
        // store reports under a restricted directory (see SecurityPlan V7.3.3).
    }
    Ok(())
}

/// Ensure parent directory exists before writing.
pub fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create output dir {}", parent.display()))?;
        }
    }
    Ok(())
}
