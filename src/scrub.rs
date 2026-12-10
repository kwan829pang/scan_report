//! Lightweight secret scrubbing before LLM egress or log emission.

/// Pattern → risk label used by scrubbing and clipboard classification (labels only).
const SECRET_KIND_PATTERNS: &[(&str, &str)] = &[
    ("-----BEGIN ", "pem_or_private_key"),
    ("AKIA", "aws_access_key_prefix"),
    ("ASIA", "aws_access_key_prefix"),
    ("aws_secret_access_key", "aws_secret_field"),
    ("private_key", "private_key_field"),
    ("client_secret", "client_secret"),
    ("api_key=", "api_key_assignment"),
    ("apikey=", "api_key_assignment"),
    ("password=", "password_assignment"),
    ("passwd=", "password_assignment"),
    ("Bearer ", "bearer_token"),
];

/// Detect credential-like kinds in text. Returns labels only — never matched substrings.
pub fn detect_secret_kinds(text: &str) -> Vec<&'static str> {
    let mut kinds: Vec<&'static str> = Vec::new();
    let lower = text.to_ascii_lowercase();
    for (pat, label) in SECRET_KIND_PATTERNS {
        let hit = text.contains(pat) || lower.contains(&pat.to_ascii_lowercase());
        if hit && !kinds.contains(label) {
            kinds.push(label);
        }
    }
    if looks_high_entropy_token(text) && !kinds.contains(&"high_entropy_token") {
        kinds.push("high_entropy_token");
    }
    kinds
}

/// Coarse risk from detected labels.
pub fn risk_from_kinds(kinds: &[&str]) -> &'static str {
    if kinds.is_empty() {
        return "none";
    }
    const HIGH: &[&str] = &[
        "pem_or_private_key",
        "aws_access_key_prefix",
        "aws_secret_field",
        "private_key_field",
        "bearer_token",
        "client_secret",
    ];
    if kinds.iter().any(|k| HIGH.contains(k)) {
        "high"
    } else {
        "medium"
    }
}

fn looks_high_entropy_token(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() < 32 || trimmed.len() > 512 {
        return false;
    }
    if trimmed.contains(' ') || trimmed.contains('\n') {
        return false;
    }
    let alnum = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=' || *c == '-' || *c == '_')
        .count();
    alnum * 100 / trimmed.len() >= 90
}

/// Scrub credential-like substrings from free-form lines before LLM egress.
pub fn scrub_secrets_line(line: &str) -> String {
    let mut out = line.to_string();
    let replacements = [
        ("-----BEGIN ", "[REDACTED PEM/KEY BLOCK START] "),
        ("AKIA", "[REDACTED_AWS_KEY_PREFIX]"),
        ("ASIA", "[REDACTED_AWS_KEY_PREFIX]"),
        ("aws_secret_access_key", "[REDACTED_AWS_SECRET_FIELD]"),
        ("private_key", "[REDACTED_PRIVATE_KEY_FIELD]"),
        ("client_secret", "[REDACTED_CLIENT_SECRET]"),
        ("api_key=", "[REDACTED_API_KEY]="),
        ("apikey=", "[REDACTED_API_KEY]="),
        ("password=", "[REDACTED_PASSWORD]="),
        ("passwd=", "[REDACTED_PASSWORD]="),
        ("Bearer ", "[REDACTED_BEARER] "),
    ];
    for (pat, repl) in replacements {
        if out.contains(pat) {
            out = out.replace(pat, repl);
            continue;
        }
        let lower = out.to_ascii_lowercase();
        let needle = pat.to_ascii_lowercase();
        if let Some(idx) = lower.find(&needle) {
            out.replace_range(idx..idx + pat.len(), repl);
        }
    }
    out
}

/// Scrub an entire report body line-by-line.
pub fn scrub_report(body: &str) -> String {
    body.lines()
        .map(scrub_secrets_line)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_aws_and_pem() {
        let s = scrub_secrets_line("key=AKIAabcdef password=secret");
        assert!(s.contains("[REDACTED_AWS_KEY_PREFIX]"));
        assert!(s.contains("[REDACTED_PASSWORD]"));
        let pem = scrub_secrets_line("-----BEGIN PRIVATE KEY-----");
        assert!(pem.contains("[REDACTED PEM/KEY BLOCK START]"));
    }

    #[test]
    fn detect_kinds_labels_only() {
        let kinds = detect_secret_kinds("Authorization: Bearer abc password=x");
        assert!(kinds.contains(&"bearer_token"));
        assert!(kinds.contains(&"password_assignment"));
        assert_eq!(risk_from_kinds(&kinds), "high");
    }
}
