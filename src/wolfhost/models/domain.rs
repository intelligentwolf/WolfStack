use serde::{Deserialize, Serialize};
use crate::wolfhost::models::service::{HostingService, ServiceBackend};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub value: String,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
}

fn default_ttl() -> u32 { 3600 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Domain {
    pub id: String,
    pub service_id: String,
    pub customer_id: String,
    pub name: String,
    #[serde(default = "default_domain_type")]
    pub domain_type: DomainType,
    #[serde(default)]
    pub document_root: String,
    #[serde(default)]
    pub dns_records: Vec<DnsRecord>,
    pub status: DomainStatus,
    pub created_at: String,
}

fn default_domain_type() -> DomainType { DomainType::Primary }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum DomainType {
    Primary,
    Addon,
    Subdomain,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    Active,
    PendingDns,
    Suspended,
}

#[derive(Debug, Deserialize)]
pub struct CreateDomainRequest {
    pub service_id: String,
    pub name: String,
    #[serde(default = "default_domain_type")]
    pub domain_type: DomainType,
    #[serde(default)]
    pub document_root: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateDomainRequest {
    pub document_root: Option<String>,
    pub dns_records: Option<Vec<DnsRecord>>,
    pub status: Option<DomainStatus>,
}

/// Normalize a domain name for comparison keys (trim whitespace, strip trailing dots, lowercase).
pub fn normalize_domain_key(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Normalize and strictly validate a domain name (ASCII DNS hostname with at least two labels).
pub fn normalize_and_validate_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Domain name cannot be empty".to_string());
    }
    if trimmed.ends_with("..") {
        return Err("Domain name cannot end with multiple dots".to_string());
    }
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let norm = stripped.to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 253 {
        return Err("Domain name length must be between 1 and 253 characters".to_string());
    }
    let labels: Vec<&str> = norm.split('.').collect();
    if labels.len() < 2 {
        return Err("Domain name must contain at least two labels".to_string());
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("Each domain label must be between 1 and 63 characters".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("Domain labels cannot start or end with a hyphen".to_string());
        }
        if !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err("Domain name contains invalid characters".to_string());
        }
    }
    if let Some(tld) = labels.last()
        && !tld.bytes().any(|b| b.is_ascii_lowercase())
    {
        return Err("Top-level domain must contain at least one letter".to_string());
    }
    Ok(norm)
}

/// Validate a customer-supplied document root path for safe container shell usage.
pub fn validate_document_root(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Ok(());
    }
    if raw.len() > 255 {
        return Err("Document root path is too long".to_string());
    }
    if !raw.starts_with("/var/www/") && !raw.starts_with("/home/") {
        return Err("Document root must start with /var/www/ or /home/".to_string());
    }
    if raw.contains("..") || raw.contains("//") {
        return Err("Document root cannot contain '..' or '//'".to_string());
    }
    if !raw.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-')
    }) {
        return Err("Document root contains invalid characters".to_string());
    }
    Ok(())
}

/// Validate a DNS record name against injection characters and cross-zone FQDNs.
pub fn validate_dns_record_name(raw: &str, normalized_domain: &str) -> Result<(), String> {
    if raw.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'/' | b'?' | b'#' | b'\\')) {
        return Err("DNS record name contains invalid characters".to_string());
    }
    if raw.ends_with('.') {
        let fqdn = normalize_domain_key(raw);
        let suffix = format!(".{}", normalized_domain);
        if fqdn != normalized_domain && !fqdn.ends_with(&suffix) {
            return Err(format!("DNS record name must belong to domain '{}'", normalized_domain));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainConflict {
    CrossTenant,
    DuplicateOwn,
}

fn domains_overlap(a: &str, b: &str) -> bool {
    a == b
        || a.ends_with(&format!(".{}", b))
        || b.ends_with(&format!(".{}", a))
}

/// Check whether claiming `candidate` for `claimant_customer_id` conflicts with any existing
/// service or domain record. Cross-tenant conflicts (exact or parent/child overlap) are always
/// checked across all rows before returning `DuplicateOwn`.
pub fn check_domain_claim_conflict(
    candidate: &str,
    claimant_customer_id: &str,
    services: &[HostingService],
    domains: &[Domain],
    ignore_service_id: Option<&str>,
    ignore_domain_id: Option<&str>,
) -> Option<DomainConflict> {
    let cand = normalize_domain_key(candidate);
    if cand.is_empty() {
        return None;
    }

    let mut duplicate_own = false;

    for s in services {
        if ignore_service_id == Some(s.id.as_str()) {
            continue;
        }
        let existing = normalize_domain_key(&s.domain);
        if existing.is_empty() {
            continue;
        }
        if s.customer_id != claimant_customer_id {
            if domains_overlap(&cand, &existing) {
                return Some(DomainConflict::CrossTenant);
            }
        } else if existing == cand {
            duplicate_own = true;
        }
    }

    for d in domains {
        if ignore_domain_id == Some(d.id.as_str()) {
            continue;
        }
        let existing = normalize_domain_key(&d.name);
        if existing.is_empty() {
            continue;
        }
        if d.customer_id != claimant_customer_id {
            if domains_overlap(&cand, &existing) {
                return Some(DomainConflict::CrossTenant);
            }
        } else if existing == cand {
            duplicate_own = true;
        }
    }

    if duplicate_own {
        Some(DomainConflict::DuplicateOwn)
    } else {
        None
    }
}

/// Return true if `domain_name` is still referenced by any service or any domain row
/// other than `deleting_domain_id`.
pub fn domain_still_referenced_after_delete(
    domain_name: &str,
    deleting_domain_id: Option<&str>,
    services: &[HostingService],
    domains: &[Domain],
) -> bool {
    let target = normalize_domain_key(domain_name);
    if target.is_empty() {
        return false;
    }
    if services.iter().any(|s| normalize_domain_key(&s.domain) == target) {
        return true;
    }
    domains.iter().any(|d| {
        deleting_domain_id != Some(d.id.as_str()) && normalize_domain_key(&d.name) == target
    })
}

/// Return true if `customer_id` exclusively owns the native domain `domain` (optionally scoped
/// to `service_id`). Rejects invalid domains, domains claimed by another tenant's service, and
/// poisoned duplicate `Domain` rows where another tenant holds an earlier or equal `created_at`.
pub fn customer_exclusively_owns_native_domain(
    customer_id: &str,
    service_id: Option<&str>,
    domain: &str,
    services: &[HostingService],
    domains: &[Domain],
) -> bool {
    let norm = match normalize_and_validate_domain(domain) {
        Ok(d) => d,
        Err(_) => return false,
    };

    // Another customer's service primary domain always wins.
    if services.iter().any(|s| {
        s.customer_id != customer_id && normalize_domain_key(&s.domain) == norm
    }) {
        return false;
    }

    // Caller's own native service primary domain matches.
    if services.iter().any(|s| {
        s.customer_id == customer_id
            && s.backend == ServiceBackend::Native
            && service_id.is_none_or(|sid| s.id == sid)
            && normalize_domain_key(&s.domain) == norm
    }) {
        return true;
    }

    // Otherwise check Domain rows: caller's earliest matching row must strictly predate
    // any other customer's matching row.
    let caller_earliest = domains
        .iter()
        .filter(|d| {
            d.customer_id == customer_id
                && service_id.is_none_or(|sid| d.service_id == sid)
                && normalize_domain_key(&d.name) == norm
        })
        .map(|d| d.created_at.as_str())
        .min();

    let caller_ts = match caller_earliest {
        Some(ts) => ts,
        None => return false,
    };

    !domains.iter().any(|d| {
        d.customer_id != customer_id
            && normalize_domain_key(&d.name) == norm
            && d.created_at.as_str() <= caller_ts
    })
}

/// Check whether `customer_id` owns any parent domain of `subdomain` in services or domains.
pub fn customer_owns_parent_domain(
    customer_id: &str,
    subdomain: &str,
    services: &[HostingService],
    domains: &[Domain],
) -> bool {
    let norm = normalize_domain_key(subdomain);
    let owns_svc_parent = services.iter().any(|s| {
        if s.customer_id != customer_id {
            return false;
        }
        let parent = normalize_domain_key(&s.domain);
        !parent.is_empty() && norm.ends_with(&format!(".{}", parent))
    });
    if owns_svc_parent {
        return true;
    }
    domains.iter().any(|d| {
        if d.customer_id != customer_id {
            return false;
        }
        let parent = normalize_domain_key(&d.name);
        !parent.is_empty() && norm.ends_with(&format!(".{}", parent))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wolfhost::models::service::{BillingCycle, ServiceStatus, ServiceUsage};

    fn make_service(id: &str, customer_id: &str, domain: &str, backend: ServiceBackend) -> HostingService {
        HostingService {
            id: id.to_string(),
            customer_id: customer_id.to_string(),
            plan_id: "plan1".to_string(),
            domain: domain.to_string(),
            status: ServiceStatus::Active,
            billing_cycle: BillingCycle::Monthly,
            next_billing: String::new(),
            server_node: String::new(),
            home_dir: String::new(),
            container_name: "c1".to_string(),
            container_ip: "10.0.0.2".to_string(),
            host_ip: "1.2.3.4".to_string(),
            host_hostname: String::new(),
            ftp_port: 0,
            usage: ServiceUsage::default(),
            backend,
            da_instance_id: String::new(),
            da_username: String::new(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            expires_at: String::new(),
        }
    }

    fn make_domain(id: &str, service_id: &str, customer_id: &str, name: &str, created_at: &str) -> Domain {
        Domain {
            id: id.to_string(),
            service_id: service_id.to_string(),
            customer_id: customer_id.to_string(),
            name: name.to_string(),
            domain_type: DomainType::Addon,
            document_root: String::new(),
            dns_records: Vec::new(),
            status: DomainStatus::Active,
            created_at: created_at.to_string(),
        }
    }

    #[test]
    fn test_normalize_and_validate_domain() {
        assert_eq!(normalize_and_validate_domain("  Example.COM. ").unwrap(), "example.com");
        assert_eq!(normalize_and_validate_domain("sub-1.example.co.uk").unwrap(), "sub-1.example.co.uk");
        assert!(normalize_and_validate_domain("").is_err());
        assert!(normalize_and_validate_domain("localhost").is_err());
        assert!(normalize_and_validate_domain("example.com..").is_err());
        assert!(normalize_and_validate_domain("-bad.example.com").is_err());
        assert!(normalize_and_validate_domain("bad-.example.com").is_err());
        assert!(normalize_and_validate_domain("127.0.0.1").is_err());
        assert!(normalize_and_validate_domain("evil.com;id").is_err());
        assert!(normalize_and_validate_domain("a..b.com").is_err());
        assert!(normalize_and_validate_domain(&format!("{}.com", "a".repeat(64))).is_err());
        let long_dom = format!("{}.{}.{}.{}.com", "a".repeat(62), "b".repeat(62), "c".repeat(62), "d".repeat(62));
        assert!(normalize_and_validate_domain(&long_dom).is_err());
    }

    #[test]
    fn test_validate_document_root() {
        assert!(validate_document_root("").is_ok());
        assert!(validate_document_root("/var/www/html").is_ok());
        assert!(validate_document_root("/var/www/sub.example-1_2").is_ok());
        assert!(validate_document_root("/home/user/domains/example.com/public_html").is_ok());
        assert!(validate_document_root("/etc/passwd").is_err());
        assert!(validate_document_root("/var/www/../etc").is_err());
        assert!(validate_document_root("/var/www//html").is_err());
        assert!(validate_document_root("/var/www/html;id").is_err());
        assert!(validate_document_root(&format!("/var/www/{}", "a".repeat(250))).is_err());
    }

    #[test]
    fn test_validate_dns_record_name() {
        assert!(validate_dns_record_name("@", "example.com").is_ok());
        assert!(validate_dns_record_name("www", "example.com").is_ok());
        assert!(validate_dns_record_name("example.com.", "example.com").is_ok());
        assert!(validate_dns_record_name("www.example.com.", "example.com").is_ok());
        assert!(validate_dns_record_name("other.com.", "example.com").is_err());
        assert!(validate_dns_record_name("www/evil", "example.com").is_err());
        assert!(validate_dns_record_name("www?x=1", "example.com").is_err());
        assert!(validate_dns_record_name("www example.com", "example.com").is_err());
    }

    #[test]
    fn test_check_domain_claim_conflict() {
        let services = vec![
            make_service("s_alice", "alice", "alice.co.uk", ServiceBackend::Native),
            make_service("s_bob", "bob", "victim.example.com", ServiceBackend::Native),
        ];
        let domains = vec![
            make_domain("d_bob", "s_bob", "bob", "addon.example.com", "2026-01-01T00:00:00Z"),
        ];

        // Exact cross-tenant
        assert_eq!(
            check_domain_claim_conflict("VICTIM.EXAMPLE.COM.", "alice", &services, &domains, None, None),
            Some(DomainConflict::CrossTenant)
        );
        // Cross-tenant subdomain/parent overlap
        assert_eq!(
            check_domain_claim_conflict("www.victim.example.com", "alice", &services, &domains, None, None),
            Some(DomainConflict::CrossTenant)
        );
        assert_eq!(
            check_domain_claim_conflict("example.com", "alice", &services, &domains, None, None),
            Some(DomainConflict::CrossTenant)
        );
        assert_eq!(
            check_domain_claim_conflict("sub.addon.example.com", "alice", &services, &domains, None, None),
            Some(DomainConflict::CrossTenant)
        );
        // Same-tenant duplicate vs subdomain
        assert_eq!(
            check_domain_claim_conflict("alice.co.uk", "alice", &services, &domains, None, None),
            Some(DomainConflict::DuplicateOwn)
        );
        assert_eq!(
            check_domain_claim_conflict("sub.alice.co.uk", "alice", &services, &domains, None, None),
            None
        );
        // Unrelated shared public suffix (.co.uk) is allowed
        assert_eq!(
            check_domain_claim_conflict("bob.co.uk", "bob", &services, &domains, None, None),
            None
        );
        // Cross-tenant takes priority over DuplicateOwn
        let poisoned = vec![
            make_domain("d_alice_dup", "s_alice", "alice", "victim.example.com", "2026-02-01T00:00:00Z"),
        ];
        assert_eq!(
            check_domain_claim_conflict("victim.example.com", "alice", &services, &poisoned, None, None),
            Some(DomainConflict::CrossTenant)
        );
        // Ignore self when updating service
        assert_eq!(
            check_domain_claim_conflict("alice.co.uk", "alice", &services, &domains, Some("s_alice"), None),
            None
        );
    }

    #[test]
    fn test_domain_still_referenced_after_delete() {
        let services = vec![make_service("s1", "bob", "victim.example.com", ServiceBackend::Native)];
        let domains = vec![
            make_domain("d1", "s1", "bob", "shared.example.com", "2026-01-01T00:00:00Z"),
            make_domain("d2", "s2", "alice", "shared.example.com", "2026-02-01T00:00:00Z"),
            make_domain("d3", "s2", "alice", "solo.example.com", "2026-02-01T00:00:00Z"),
        ];
        assert!(domain_still_referenced_after_delete("VICTIM.EXAMPLE.COM.", None, &services, &domains));
        assert!(domain_still_referenced_after_delete("shared.example.com", Some("d2"), &services, &domains));
        assert!(!domain_still_referenced_after_delete("solo.example.com", Some("d3"), &services, &domains));
    }

    #[test]
    fn test_customer_exclusively_owns_native_domain() {
        let services = vec![
            make_service("s_bob", "bob", "victim.example.com", ServiceBackend::Native),
            make_service("s_alice", "alice", "alice.example.com", ServiceBackend::Native),
        ];
        let domains = vec![
            make_domain("d_alice_poison", "s_alice", "alice", "victim.example.com", "2026-02-01T00:00:00Z"),
            make_domain("d_bob_addon", "s_bob", "bob", "addon.example.com", "2026-01-01T00:00:00Z"),
            make_domain("d_alice_addon_dup", "s_alice", "alice", "addon.example.com", "2026-02-01T00:00:00Z"),
            make_domain("d_alice_addon_tie", "s_alice", "alice", "tie.example.com", "2026-01-01T00:00:00Z"),
            make_domain("d_bob_addon_tie", "s_bob", "bob", "tie.example.com", "2026-01-01T00:00:00Z"),
        ];
        assert!(customer_exclusively_owns_native_domain("bob", Some("s_bob"), "victim.example.com", &services, &domains));
        assert!(!customer_exclusively_owns_native_domain("alice", Some("s_alice"), "victim.example.com", &services, &domains));
        assert!(customer_exclusively_owns_native_domain("bob", Some("s_bob"), "addon.example.com", &services, &domains));
        assert!(!customer_exclusively_owns_native_domain("alice", Some("s_alice"), "addon.example.com", &services, &domains));
        // Equal timestamp fails safe for both tenants
        assert!(!customer_exclusively_owns_native_domain("alice", Some("s_alice"), "tie.example.com", &services, &domains));
        assert!(!customer_exclusively_owns_native_domain("bob", Some("s_bob"), "tie.example.com", &services, &domains));
        // Invalid domain rejected
        assert!(!customer_exclusively_owns_native_domain("alice", Some("s_alice"), "bad;domain", &services, &domains));
        // Wrong service_id rejected
        assert!(!customer_exclusively_owns_native_domain("bob", Some("s_alice"), "victim.example.com", &services, &domains));
    }
}
