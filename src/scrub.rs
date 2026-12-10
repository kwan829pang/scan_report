//! Lightweight secret scrubbing before LLM egress or log emission.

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
}
