//! Shared sensitive / management listener port classification for scan findings.

/// High-risk cleartext admin, DB, remote desktop, and orchestration listeners.
pub const SENSITIVE_PORTS: &[u16] = &[
    21,    // FTP
    22,    // SSH (flag when wildcard-bound — review exposure)
    23,    // Telnet
    111,   // RPC bind
    135,   // MS-RPC
    139,   // NetBIOS
    445,   // SMB
    1433,  // MSSQL
    1521,  // Oracle
    2375,  // Docker API (unencrypted)
    2376,  // Docker API TLS
    3306,  // MySQL
    3389,  // RDP
    5432,  // PostgreSQL
    5601,  // Kibana
    5900,  // VNC
    5985,  // WinRM HTTP
    5986,  // WinRM HTTPS
    6379,  // Redis
    6443,  // Kubernetes API
    7001,  // WebLogic
    8500,  // Consul
    9200,  // Elasticsearch
    9300,  // Elasticsearch transport
    10250, // kubelet
    11211, // Memcached
    27017, // MongoDB
];

/// Common cleartext HTTP listeners (Medium when wildcard-bound).
pub const CLEARTEXT_HTTP_PORTS: &[u16] = &[80, 8000, 8080, 8081, 8888, 9000];

pub fn is_sensitive_port(port: u16) -> bool {
    SENSITIVE_PORTS.contains(&port)
}

pub fn is_cleartext_http_port(port: u16) -> bool {
    CLEARTEXT_HTTP_PORTS.contains(&port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_common_mgmt_and_db() {
        assert!(is_sensitive_port(22));
        assert!(is_sensitive_port(5985));
        assert!(is_sensitive_port(6443));
        assert!(is_sensitive_port(9200));
        assert!(is_cleartext_http_port(8080));
        assert!(!is_sensitive_port(443));
    }
}
