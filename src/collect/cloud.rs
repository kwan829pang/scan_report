use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use anyhow::Result;

use super::writer::ReportWriter;

const IMDS_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80);
const IMDS_TIMEOUT: Duration = Duration::from_secs(2);

pub fn collect(w: &mut ReportWriter) -> Result<()> {
    w.section("Module F: Cloud Metadata & Environment")?;

    let (imds_v2, token) = probe_imdsv2(w)?;
    write_instance_identity(w, token.as_deref())?;
    write_iam_role(w, token.as_deref())?;
    w.kv(
        "imds_posture",
        if imds_v2 {
            "IMDSv2 token required/available"
        } else if token.is_none() {
            // Check if v1 responds
            "see imds_v1_status below"
        } else {
            "mixed"
        },
    )?;

    w.blank()?;
    w.flush()?;
    Ok(())
}

fn probe_imdsv2(w: &mut ReportWriter) -> Result<(bool, Option<String>)> {
    w.line("--- IMDS posture ---")?;
    match put_token() {
        Ok(token) => {
            w.kv("imdsv2_token", "obtained")?;
            // Verify v1 still open without token
            match get_path("/latest/meta-data/", None) {
                Ok(_) => {
                    w.kv(
                        "imds_v1_status",
                        "responds_without_token (IMDSv1 still reachable)",
                    )?;
                }
                Err(_) => {
                    w.kv("imds_v1_status", "blocked_or_unavailable")?;
                }
            }
            Ok((true, Some(token)))
        }
        Err(e) => {
            w.kv("imdsv2_token", &format!("unavailable: {e}"))?;
            match get_path("/latest/meta-data/", None) {
                Ok(_) => {
                    w.kv(
                        "imds_v1_status",
                        "responds_without_token (IMDSv1 open; v2 not enforced)",
                    )?;
                    Ok((false, None))
                }
                Err(e2) => {
                    w.kv("imds_v1_status", &format!("unavailable: {e2}"))?;
                    w.warn("IMDS not reachable (not an AWS-like instance, or blocked)")?;
                    Ok((false, None))
                }
            }
        }
    }
}

fn write_instance_identity(w: &mut ReportWriter, token: Option<&str>) -> Result<()> {
    w.line("--- Instance identity ---")?;
    for (label, path) in [
        ("instance_id", "/latest/meta-data/instance-id"),
        ("instance_type", "/latest/meta-data/instance-type"),
        ("availability_zone", "/latest/meta-data/placement/availability-zone"),
        (
            "region",
            "/latest/meta-data/placement/region",
        ),
    ] {
        match get_path(path, token) {
            Ok(v) => w.kv(label, v.trim())?,
            Err(e) => w.kv(label, &format!("unavailable: {e}"))?,
        }
    }

    // Security groups
    match get_path("/latest/meta-data/security-groups", token) {
        Ok(v) => {
            w.line("security_groups:")?;
            for line in v.lines() {
                let line = line.trim();
                if !line.is_empty() {
                    w.line(&format!("  - {line}"))?;
                }
            }
        }
        Err(e) => w.kv("security_groups", &format!("unavailable: {e}"))?,
    }

    // Mac -> security group ids (names already above)
    if let Ok(macs) = get_path("/latest/meta-data/network/interfaces/macs/", token) {
        for mac in macs.lines() {
            let mac = mac.trim().trim_end_matches('/');
            if mac.is_empty() {
                continue;
            }
            let sg_path = format!(
                "/latest/meta-data/network/interfaces/macs/{mac}/security-group-ids"
            );
            match get_path(&sg_path, token) {
                Ok(ids) => {
                    w.line(&format!("security_group_ids (mac={mac}):"))?;
                    for id in ids.lines() {
                        let id = id.trim();
                        if !id.is_empty() {
                            w.line(&format!("  - {id}"))?;
                        }
                    }
                }
                Err(_) => {}
            }
        }
    }
    Ok(())
}

fn write_iam_role(w: &mut ReportWriter, token: Option<&str>) -> Result<()> {
    w.line("--- Attached IAM role (name / policy ids only; no secrets) ---")?;
    match get_path("/latest/meta-data/iam/info", token) {
        Ok(info) => {
            // JSON-ish; extract InstanceProfileArn / Code without dumping credentials
            for key in ["InstanceProfileArn", "InstanceProfileId", "Code"] {
                if let Some(val) = json_string_field(&info, key) {
                    w.kv(key, &val)?;
                }
            }
        }
        Err(e) => w.kv("iam_info", &format!("unavailable: {e}"))?,
    }

    match get_path("/latest/meta-data/iam/security-credentials/", token) {
        Ok(roles) => {
            for role in roles.lines() {
                let role = role.trim().trim_end_matches('/');
                if role.is_empty() {
                    continue;
                }
                w.kv("iam_role_name", role)?;
                // Do NOT fetch the role credential document (contains AccessKeyId/Secret/Token)
                w.line(
                    "iam_credentials: intentionally_not_fetched (role name only)",
                )?;
            }
        }
        Err(e) => w.kv("iam_role_name", &format!("unavailable: {e}"))?,
    }
    Ok(())
}

fn put_token() -> Result<String> {
    let req = concat!(
        "PUT /latest/api/token HTTP/1.1\r\n",
        "Host: 169.254.169.254\r\n",
        "X-aws-ec2-metadata-token-ttl-seconds: 60\r\n",
        "Connection: close\r\n",
        "\r\n"
    );
    let body = http_exchange(req)?;
    let token = body.trim().to_string();
    if token.is_empty() {
        anyhow::bail!("empty IMDSv2 token");
    }
    Ok(token)
}

fn get_path(path: &str, token: Option<&str>) -> Result<String> {
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n"
    );
    if let Some(t) = token {
        req.push_str(&format!("X-aws-ec2-metadata-token: {t}\r\n"));
    }
    req.push_str("\r\n");
    http_exchange(&req)
}

fn http_exchange(request: &str) -> Result<String> {
    let mut stream = TcpStream::connect_timeout(&IMDS_ADDR, IMDS_TIMEOUT)?;
    stream.set_read_timeout(Some(IMDS_TIMEOUT))?;
    stream.set_write_timeout(Some(IMDS_TIMEOUT))?;
    stream.write_all(request.as_bytes())?;

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    let raw = String::from_utf8_lossy(&buf);
    let (headers, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or(("", raw.as_ref()));

    let status_ok = headers.lines().next().map(|l| l.contains(" 200")).unwrap_or(false);
    if !status_ok {
        anyhow::bail!("IMDS HTTP error: {}", headers.lines().next().unwrap_or("no status"));
    }
    Ok(body.to_string())
}

fn json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let after = &json[idx + needle.len()..];
    let after = after.trim_start().trim_start_matches(':').trim_start();
    if let Some(rest) = after.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    // non-string
    let end = after.find([',', '}']).unwrap_or(after.len());
    Some(after[..end].trim().to_string())
}
