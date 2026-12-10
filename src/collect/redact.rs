use std::path::Path;

/// Paths / filenames that must never be opened for content.
pub fn is_denied_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if matches!(
        name.as_str(),
        ".env"
            | ".env.local"
            | ".env.production"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "id_rsa.bak"
            | "id_ed25519.bak"
            | "credentials"
            | "credentials.csv"
            | "credentials.json"
            | "service-account.json"
            | "application_default_credentials.json"
            | "token"
            | "token.json"
            | "access-token"
            | "accesstokens.json"
            | "secret.yaml"
            | "secret.yml"
            | "secrets.yaml"
            | "secrets.yml"
            | "kubeconfig"
            | ".dockercfg"
    ) {
        return true;
    }

    let s = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    if s.ends_with("/.aws/credentials")
        || s.contains("/.aws/credentials")
        || (s.contains("/.azure/")
            && (name.contains("token") || name.contains("credential")))
        || (s.contains("/.config/gcloud/")
            && (name.contains("credential") || name.contains("application_default")))
        || s.contains("/var/run/secrets/kubernetes.io/")
        || s.ends_with("/.docker/config.json")
        || (s.ends_with("/environ") && s.contains("/proc/") && s.contains("/environ"))
    {
        return true;
    }

    if name.ends_with(".pem")
        || name.ends_with(".key")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
    {
        return true;
    }

    false
}

/// True when only path + owner + mode should be recorded (no content).
pub fn is_metadata_only(path: &Path) -> bool {
    if is_denied_path(path) {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "shadow" | "gshadow" | "authorized_keys" | "id_rsa.pub" | "known_hosts"
    ) || path.to_string_lossy().contains("/.ssh/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn denies_env_and_keys() {
        assert!(is_denied_path(Path::new("/app/.env")));
        assert!(is_denied_path(Path::new("/home/u/.ssh/id_rsa")));
        assert!(is_denied_path(Path::new("/home/u/.aws/credentials")));
        assert!(is_denied_path(Path::new("/proc/1/environ")));
        assert!(is_denied_path(Path::new(
            "/var/run/secrets/kubernetes.io/serviceaccount/token"
        )));
        assert!(is_denied_path(Path::new("/keys/app.pem")));
        assert!(is_denied_path(Path::new("/sa/service-account.json")));
        assert!(!is_denied_path(Path::new("/etc/passwd")));
    }

    #[test]
    fn metadata_only_shadow_ssh() {
        assert!(is_metadata_only(&PathBuf::from("/etc/shadow")));
        assert!(is_metadata_only(&PathBuf::from(
            "/home/u/.ssh/authorized_keys"
        )));
    }
}
