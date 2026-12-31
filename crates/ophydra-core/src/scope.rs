//! Network scope model for policy v2 (ADR 0010/0014).
//!
//! These types model explicit, default-deny network authorization grants
//! (exact host, constrained DNS suffix, IP, CIDR, ports and transport) plus a
//! validated minimum request interval. The policy layer, engine scheduler and
//! `ophydra-net` runtime consume them for live network-mode enforcement.

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

const MAX_HOSTNAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// Maximum accepted `min_interval_ms` in a network scope (ADR 0014).
pub const MAX_MIN_INTERVAL_MS: u64 = 60_000;
/// Default `min_interval_ms` when the field is omitted from configuration.
pub const DEFAULT_MIN_INTERVAL_MS: u64 = 1_000;

/// Error returned when a network scope value or grant is invalid.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScopeModelError {
    /// A host pattern, hostname or CIDR value is syntactically invalid.
    #[error("invalid {kind} `{value}`: {reason}")]
    InvalidSyntax {
        /// Kind of value that failed validation.
        kind: &'static str,
        /// Rejected value.
        value: String,
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A port range was invalid.
    #[error("invalid port range `{value}`: {reason}")]
    InvalidPortRange {
        /// Rejected value.
        value: String,
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A grant did not declare any port ranges.
    #[error("network grant must declare at least one port range")]
    EmptyPorts,
    /// A grant did not declare any transports.
    #[error("network grant must declare at least one transport")]
    EmptyTransports,
    /// The minimum interval exceeded [`MAX_MIN_INTERVAL_MS`].
    #[error("min_interval_ms `{value}` exceeds the maximum of {maximum}")]
    InvalidMinInterval {
        /// Rejected interval.
        value: u64,
        /// Maximum allowed interval.
        maximum: u64,
    },
}

fn invalid_syntax(
    kind: &'static str,
    value: impl Into<String>,
    reason: &'static str,
) -> ScopeModelError {
    ScopeModelError::InvalidSyntax {
        kind,
        value: value.into(),
        reason,
    }
}

/// Network transport for a policy grant or authorization request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkTransport {
    /// Plain TCP.
    Tcp,
    /// TLS over TCP.
    Tls,
    /// UDP.
    Udp,
}

impl NetworkTransport {
    /// Stable lowercase representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Udp => "udp",
        }
    }
}

impl fmt::Display for NetworkTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated network endpoint declared by a live adapter for one target.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetworkTarget {
    host: String,
    port: u16,
    transport: NetworkTransport,
}

impl NetworkTarget {
    /// Creates a validated endpoint with a canonical host, non-zero port and
    /// transport.
    pub fn new(
        host: impl Into<String>,
        port: u16,
        transport: NetworkTransport,
    ) -> Result<Self, ScopeModelError> {
        if port == 0 {
            return Err(ScopeModelError::InvalidPortRange {
                value: port.to_string(),
                reason: "ports must be greater than zero",
            });
        }
        let raw = host.into();
        let Some(normalized) = NormalizedHost::parse(&raw) else {
            return Err(invalid_syntax(
                "host",
                raw,
                "must be an IPv4/IPv6 literal or valid DNS hostname",
            ));
        };
        Ok(Self {
            host: normalized.to_string(),
            port,
            transport,
        })
    }

    /// Canonical host (lowercase DNS or IP literal).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Target port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Target transport.
    #[must_use]
    pub const fn transport(&self) -> NetworkTransport {
        self.transport
    }
}

impl fmt::Display for NetworkTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{} ({})", self.host, self.port, self.transport)
    }
}

/// Validated IP network in CIDR notation with host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    network: IpAddr,
    prefix: u8,
}

impl IpCidr {
    /// Creates a CIDR from an address and prefix length.
    ///
    /// The address must already have all host bits cleared (a network address).
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self, ScopeModelError> {
        match address {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(invalid_syntax(
                        "CIDR",
                        format!("{v4}/{prefix}"),
                        "IPv4 prefix must be between 0 and 32",
                    ));
                }
                let raw = u32::from(v4);
                let mask = prefix_mask_u32(prefix);
                if raw & !mask != 0 {
                    return Err(invalid_syntax(
                        "CIDR",
                        format!("{v4}/{prefix}"),
                        "host bits must be zero",
                    ));
                }
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(invalid_syntax(
                        "CIDR",
                        format!("{v6}/{prefix}"),
                        "IPv6 prefix must be between 0 and 128",
                    ));
                }
                let raw = u128::from(v6);
                let mask = prefix_mask_u128(prefix);
                if raw & !mask != 0 {
                    return Err(invalid_syntax(
                        "CIDR",
                        format!("{v6}/{prefix}"),
                        "host bits must be zero",
                    ));
                }
            }
        }
        Ok(Self {
            network: address,
            prefix,
        })
    }

    /// Parses an `address/prefix` CIDR string.
    pub fn parse(raw: &str) -> Result<Self, ScopeModelError> {
        let trimmed = raw.trim();
        let Some((address_raw, prefix_raw)) = trimmed.split_once('/') else {
            return Err(invalid_syntax("CIDR", raw, "expected address/prefix"));
        };
        let address: IpAddr = address_raw
            .parse()
            .map_err(|_| invalid_syntax("CIDR", raw, "address must be an IPv4 or IPv6 literal"))?;
        let prefix: u8 = prefix_raw
            .parse()
            .map_err(|_| invalid_syntax("CIDR", raw, "prefix length must be between 0 and 128"))?;
        Self::new(address, prefix)
    }

    /// Network address of this CIDR.
    #[must_use]
    pub const fn network(&self) -> IpAddr {
        self.network
    }

    /// Prefix length.
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Returns `true` when `ip` belongs to this network (same address family).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = prefix_mask_u32(self.prefix);
                u32::from(network) & mask == u32::from(candidate) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = prefix_mask_u128(self.prefix);
                u128::from(network) & mask == u128::from(candidate) & mask
            }
            _ => false,
        }
    }
}

const fn prefix_mask_u32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn prefix_mask_u128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for IpCidr {
    type Err = ScopeModelError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl Serialize for IpCidr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpCidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Host allowlist entry for a network grant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    /// Exact DNS hostname (case-insensitive).
    ExactDns(String),
    /// Constrained DNS suffix such as `*.example.test`, matching subdomains
    /// only (not the apex domain itself).
    DnsSuffix(String),
    /// Exact IP address.
    Ip(IpAddr),
    /// IP network in CIDR notation.
    Cidr(IpCidr),
}

impl HostPattern {
    /// Parses a host pattern: IP literal, CIDR, exact DNS name, or
    /// `*.suffix` wildcard (at least two DNS labels after the wildcard).
    pub fn parse(raw: &str) -> Result<Self, ScopeModelError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(invalid_syntax("host pattern", raw, "must not be empty"));
        }
        if trimmed.contains('/') {
            return IpCidr::parse(trimmed).map(Self::Cidr);
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        if let Some(suffix_raw) = trimmed.strip_prefix("*.") {
            let suffix = normalize_dns_name(suffix_raw)
                .map_err(|reason| invalid_syntax("DNS suffix", raw, reason))?;
            if suffix.split('.').count() < 2 {
                return Err(invalid_syntax(
                    "DNS suffix",
                    raw,
                    "wildcard suffix must contain at least two DNS labels",
                ));
            }
            return Ok(Self::DnsSuffix(suffix));
        }
        if trimmed.contains('*') {
            return Err(invalid_syntax(
                "host pattern",
                raw,
                "wildcards are only allowed as a leading `*.` label",
            ));
        }
        let hostname = normalize_dns_name(trimmed)
            .map_err(|reason| invalid_syntax("hostname", raw, reason))?;
        Ok(Self::ExactDns(hostname))
    }

    fn matches(&self, host: &NormalizedHost) -> bool {
        match (self, host) {
            (Self::ExactDns(expected), NormalizedHost::Dns(actual)) => expected == actual,
            (Self::DnsSuffix(suffix), NormalizedHost::Dns(actual)) => {
                actual.len() > suffix.len()
                    && actual.ends_with(suffix.as_str())
                    && actual.as_bytes()[actual.len() - suffix.len() - 1] == b'.'
            }
            (Self::Ip(expected), NormalizedHost::Ip(actual)) => expected == actual,
            (Self::Cidr(network), NormalizedHost::Ip(actual)) => network.contains(*actual),
            _ => false,
        }
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExactDns(host) => f.write_str(host),
            Self::DnsSuffix(suffix) => write!(f, "*.{suffix}"),
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Cidr(cidr) => write!(f, "{cidr}"),
        }
    }
}

impl FromStr for HostPattern {
    type Err = ScopeModelError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl Serialize for HostPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for HostPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn normalize_dns_name(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().strip_suffix('.').unwrap_or(raw.trim());
    if trimmed.is_empty() {
        return Err("must not be empty");
    }
    if trimmed.len() > MAX_HOSTNAME_LEN {
        return Err("hostname exceeds 253 characters");
    }
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err("DNS labels must not be empty");
        }
        if label.len() > MAX_LABEL_LEN {
            return Err("DNS labels must not exceed 63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("DNS labels must not start or end with '-'");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("DNS labels may contain only ASCII letters, digits and '-'");
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Inclusive TCP/UDP port range using non-zero ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    start: NonZeroU16,
    end: NonZeroU16,
}

impl PortRange {
    /// Creates a validated inclusive port range.
    pub fn new(start: u16, end: u16) -> Result<Self, ScopeModelError> {
        let value = if start == end {
            start.to_string()
        } else {
            format!("{start}-{end}")
        };
        let Some(start) = NonZeroU16::new(start) else {
            return Err(ScopeModelError::InvalidPortRange {
                value,
                reason: "ports must be greater than zero",
            });
        };
        let Some(end) = NonZeroU16::new(end) else {
            return Err(ScopeModelError::InvalidPortRange {
                value,
                reason: "ports must be greater than zero",
            });
        };
        if start > end {
            return Err(ScopeModelError::InvalidPortRange {
                value,
                reason: "range start must not exceed range end",
            });
        }
        Ok(Self { start, end })
    }

    /// Parses `PORT` or `START-END`.
    pub fn parse(raw: &str) -> Result<Self, ScopeModelError> {
        let trimmed = raw.trim();
        let invalid = |reason| ScopeModelError::InvalidPortRange {
            value: raw.to_owned(),
            reason,
        };
        if let Some((start_raw, end_raw)) = trimmed.split_once('-') {
            let start = start_raw
                .parse::<u16>()
                .map_err(|_| invalid("ports must be integers between 1 and 65535"))?;
            let end = end_raw
                .parse::<u16>()
                .map_err(|_| invalid("ports must be integers between 1 and 65535"))?;
            Self::new(start, end)
        } else {
            let port = trimmed
                .parse::<u16>()
                .map_err(|_| invalid("ports must be integers between 1 and 65535"))?;
            Self::new(port, port)
        }
    }

    /// First port in the range.
    #[must_use]
    pub const fn start(&self) -> u16 {
        self.start.get()
    }

    /// Last port in the range.
    #[must_use]
    pub const fn end(&self) -> u16 {
        self.end.get()
    }

    /// Returns `true` when `port` lies inside the inclusive range.
    #[must_use]
    pub const fn contains(&self, port: u16) -> bool {
        port >= self.start.get() && port <= self.end.get()
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl FromStr for PortRange {
    type Err = ScopeModelError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// One explicit network authorization grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkGrant {
    /// Allowed host pattern.
    pub host: HostPattern,
    /// Allowed port ranges (must be non-empty).
    pub ports: Vec<PortRange>,
    /// Allowed transports (must be non-empty).
    pub transports: Vec<NetworkTransport>,
}

impl NetworkGrant {
    /// Creates and validates a network grant.
    pub fn new(
        host: HostPattern,
        ports: Vec<PortRange>,
        transports: Vec<NetworkTransport>,
    ) -> Result<Self, ScopeModelError> {
        let grant = Self {
            host,
            ports,
            transports,
        };
        grant.validate()?;
        Ok(grant)
    }

    /// Validates that the grant declares at least one port range and transport.
    pub fn validate(&self) -> Result<(), ScopeModelError> {
        if self.ports.is_empty() {
            return Err(ScopeModelError::EmptyPorts);
        }
        if self.transports.is_empty() {
            return Err(ScopeModelError::EmptyTransports);
        }
        Ok(())
    }

    fn matches(&self, host: &NormalizedHost, port: u16, transport: NetworkTransport) -> bool {
        self.host.matches(host)
            && self.ports.iter().any(|range| range.contains(port))
            && self.transports.contains(&transport)
    }
}

/// Default-deny network scope consisting of explicit grants and pacing metadata.
///
/// An empty scope denies every host. The minimum interval is policy metadata
/// for future live adapters and has no effect on the simulation engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NetworkScope {
    grants: Vec<NetworkGrant>,
    min_interval_ms: u64,
}

const fn default_min_interval_ms() -> u64 {
    DEFAULT_MIN_INTERVAL_MS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkScope {
    #[serde(default)]
    grants: Vec<NetworkGrant>,
    #[serde(default = "default_min_interval_ms")]
    min_interval_ms: u64,
}

impl<'de> Deserialize<'de> for NetworkScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawNetworkScope::deserialize(deserializer)?;
        Self::new(raw.grants, raw.min_interval_ms).map_err(serde::de::Error::custom)
    }
}

impl NetworkScope {
    /// Creates a scope that denies every network target.
    #[must_use]
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Creates a scope from validated grants and a minimum request interval.
    ///
    /// `min_interval_ms` must be between `0` and [`MAX_MIN_INTERVAL_MS`].
    pub fn new(grants: Vec<NetworkGrant>, min_interval_ms: u64) -> Result<Self, ScopeModelError> {
        for grant in &grants {
            grant.validate()?;
        }
        if min_interval_ms > MAX_MIN_INTERVAL_MS {
            return Err(ScopeModelError::InvalidMinInterval {
                value: min_interval_ms,
                maximum: MAX_MIN_INTERVAL_MS,
            });
        }
        Ok(Self {
            grants,
            min_interval_ms,
        })
    }

    /// Returns `true` when no grant is declared (all network targets denied).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Declared grants in insertion order.
    #[must_use]
    pub fn grants(&self) -> &[NetworkGrant] {
        &self.grants
    }

    /// Minimum interval between network requests in milliseconds (`0` = unset).
    #[must_use]
    pub const fn min_interval_ms(&self) -> u64 {
        self.min_interval_ms
    }

    /// Authorizes a host, port and transport against the explicit grants.
    ///
    /// DNS names are matched syntactically without resolution; IP literals and
    /// CIDR networks are matched by address. Unknown or invalid hosts are denied.
    pub fn authorize(
        &self,
        host: &str,
        port: u16,
        transport: NetworkTransport,
    ) -> Result<(), NetworkScopeViolation> {
        let normalized = NormalizedHost::parse(host)
            .ok_or_else(|| NetworkScopeViolation::InvalidHost(host.to_owned()))?;
        if self
            .grants
            .iter()
            .any(|grant| grant.matches(&normalized, port, transport))
        {
            Ok(())
        } else {
            Err(NetworkScopeViolation::TargetNotAllowed {
                host: normalized.to_string(),
                port,
                transport,
            })
        }
    }

    /// Authorizes a validated [`NetworkTarget`].
    pub fn authorize_target(&self, target: &NetworkTarget) -> Result<(), NetworkScopeViolation> {
        self.authorize(target.host(), target.port(), target.transport())
    }
}

/// Reason why a network authorization request was denied.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetworkScopeViolation {
    /// The requested host is not a valid IP literal or DNS hostname.
    #[error("invalid host `{0}`")]
    InvalidHost(String),
    /// No grant in the scope authorizes this host/port/transport combination.
    #[error(
        "network target `{host}:{port}` over `{transport}` is not authorized by the network scope"
    )]
    TargetNotAllowed {
        /// Normalized host that was denied.
        host: String,
        /// Requested port.
        port: u16,
        /// Requested transport.
        transport: NetworkTransport,
    },
}

enum NormalizedHost {
    Ip(IpAddr),
    Dns(String),
}

impl NormalizedHost {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Some(Self::Ip(ip));
        }
        normalize_dns_name(trimmed).ok().map(Self::Dns)
    }
}

impl fmt::Display for NormalizedHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Dns(host) => f.write_str(host),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(host: &str, ports: &[&str], transports: &[NetworkTransport]) -> NetworkGrant {
        NetworkGrant::new(
            HostPattern::parse(host).expect("valid host"),
            ports
                .iter()
                .map(|port| PortRange::parse(port).expect("valid port"))
                .collect(),
            transports.to_vec(),
        )
        .expect("valid grant")
    }

    #[test]
    fn host_patterns_parse_and_display_canonically() {
        let cases = [
            ("API.Example.Test.", "api.example.test"),
            ("*.Example.Test", "*.example.test"),
            ("192.0.2.10", "192.0.2.10"),
            ("2001:db8::1", "2001:db8::1"),
            ("192.0.2.0/24", "192.0.2.0/24"),
            ("2001:db8::/32", "2001:db8::/32"),
            ("localhost", "localhost"),
        ];
        for (raw, canonical) in cases {
            let parsed = HostPattern::parse(raw).expect("valid pattern");
            assert_eq!(parsed.to_string(), canonical);
        }
    }

    #[test]
    fn invalid_host_patterns_are_rejected() {
        for raw in [
            "",
            "   ",
            "*",
            "*.",
            "*.test",
            "*.*.example.test",
            "foo.*.example.test",
            "bad host",
            "bad_host.example.test",
            "-bad.example.test",
            "bad-.example.test",
            "192.0.2.0/33",
            "192.0.2.1/24",
            "2001:db8::/129",
            "not-an-ip/24",
            "a..b",
        ] {
            assert!(HostPattern::parse(raw).is_err(), "raw: {raw}");
        }
    }

    #[test]
    fn cidr_contains_matches_only_same_family_inside_network() {
        let v4 = IpCidr::parse("192.0.2.0/24").expect("cidr");
        assert!(v4.contains("192.0.2.0".parse().expect("ip")));
        assert!(v4.contains("192.0.2.255".parse().expect("ip")));
        assert!(!v4.contains("192.0.3.1".parse().expect("ip")));
        assert!(!v4.contains("2001:db8::1".parse().expect("ip")));

        let v6 = IpCidr::parse("2001:db8::/32").expect("cidr");
        assert!(v6.contains("2001:db8:abcd::1".parse().expect("ip")));
        assert!(!v6.contains("2001:db9::1".parse().expect("ip")));
    }

    #[test]
    fn port_ranges_parse_and_match() {
        let single = PortRange::parse("443").expect("port");
        assert_eq!(single.start(), 443);
        assert_eq!(single.end(), 443);
        assert_eq!(single.to_string(), "443");
        assert!(single.contains(443));
        assert!(!single.contains(442));

        let range = PortRange::parse("8000-8010").expect("range");
        assert_eq!(range.to_string(), "8000-8010");
        assert!(range.contains(8000));
        assert!(range.contains(8010));
        assert!(!range.contains(8011));

        for raw in ["0", "65536", "10-5", "abc", "1-", "-2", "1-2-3"] {
            assert!(PortRange::parse(raw).is_err(), "raw: {raw}");
        }
    }

    #[test]
    fn deny_all_scope_rejects_everything() {
        let scope = NetworkScope::deny_all();
        assert!(scope.is_empty());
        let error = scope
            .authorize("api.example.test", 443, NetworkTransport::Tls)
            .expect_err("denied");
        assert!(matches!(
            error,
            NetworkScopeViolation::TargetNotAllowed { .. }
        ));
        let invalid = scope
            .authorize("not a host", 443, NetworkTransport::Tcp)
            .expect_err("invalid host denied");
        assert!(matches!(invalid, NetworkScopeViolation::InvalidHost(_)));
    }

    #[test]
    fn explicit_grants_authorize_only_matching_hosts_ports_and_transports() {
        let scope = NetworkScope::new(
            vec![
                grant("api.example.test", &["443"], &[NetworkTransport::Tls]),
                grant(
                    "*.lab.example.test",
                    &["8000-8010"],
                    &[NetworkTransport::Tcp],
                ),
                grant("192.0.2.0/24", &["22"], &[NetworkTransport::Tcp]),
            ],
            250,
        )
        .expect("valid scope");
        assert_eq!(scope.min_interval_ms(), 250);

        assert!(
            scope
                .authorize("API.EXAMPLE.TEST.", 443, NetworkTransport::Tls)
                .is_ok()
        );
        assert!(
            scope
                .authorize("api.example.test", 80, NetworkTransport::Tls)
                .is_err()
        );
        assert!(
            scope
                .authorize("api.example.test", 443, NetworkTransport::Tcp)
                .is_err()
        );

        assert!(
            scope
                .authorize("a.lab.example.test", 8000, NetworkTransport::Tcp)
                .is_ok()
        );
        assert!(
            scope
                .authorize("a.b.lab.example.test", 8010, NetworkTransport::Tcp)
                .is_ok()
        );
        assert!(
            scope
                .authorize("lab.example.test", 8000, NetworkTransport::Tcp)
                .is_err()
        );
        assert!(
            scope
                .authorize("evil-lab.example.test", 8000, NetworkTransport::Tcp)
                .is_err()
        );
        assert!(
            scope
                .authorize("a.lab.example.test", 8011, NetworkTransport::Tcp)
                .is_err()
        );

        assert!(
            scope
                .authorize("192.0.2.77", 22, NetworkTransport::Tcp)
                .is_ok()
        );
        assert!(
            scope
                .authorize("192.0.3.77", 22, NetworkTransport::Tcp)
                .is_err()
        );
    }

    #[test]
    fn grants_require_ports_and_transports() {
        let host = HostPattern::parse("api.example.test").expect("host");
        assert_eq!(
            NetworkGrant::new(host.clone(), vec![], vec![NetworkTransport::Tcp]),
            Err(ScopeModelError::EmptyPorts)
        );
        let port = PortRange::parse("443").expect("port");
        assert_eq!(
            NetworkGrant::new(host, vec![port], vec![]),
            Err(ScopeModelError::EmptyTransports)
        );
    }

    #[test]
    fn scope_serializes_and_deserializes_with_validation() {
        let scope = NetworkScope::new(
            vec![grant(
                "*.lab.example.test",
                &["8000-8010"],
                &[NetworkTransport::Tcp],
            )],
            100,
        )
        .expect("valid scope");
        let json = serde_json::to_string(&scope).expect("serializes");
        let parsed: NetworkScope = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(parsed, scope);

        let missing_min =
            r#"{"grants":[{"host":"example.test","ports":["443"],"transports":["tcp"]}]}"#;
        let defaulted: NetworkScope =
            serde_json::from_str(missing_min).expect("defaults min_interval_ms");
        assert_eq!(defaulted.min_interval_ms(), DEFAULT_MIN_INTERVAL_MS);
        assert_eq!(DEFAULT_MIN_INTERVAL_MS, 1000);

        let invalid_interval = r#"{"grants":[{"host":"example.test","ports":["443"],"transports":["tcp"]}],"min_interval_ms":60001}"#;
        assert!(serde_json::from_str::<NetworkScope>(invalid_interval).is_err());

        let invalid_host = r#"{"grants":[{"host":"*.*.example.test","ports":["443"],"transports":["tcp"]}],"min_interval_ms":0}"#;
        assert!(serde_json::from_str::<NetworkScope>(invalid_host).is_err());
        let invalid_port = r#"{"grants":[{"host":"example.test","ports":["0"],"transports":["tcp"]}],"min_interval_ms":0}"#;
        assert!(serde_json::from_str::<NetworkScope>(invalid_port).is_err());
    }

    #[test]
    fn min_interval_bounds_are_validated() {
        assert!(NetworkScope::new(vec![], 0).is_ok());
        assert!(NetworkScope::new(vec![], MAX_MIN_INTERVAL_MS).is_ok());
        assert_eq!(
            NetworkScope::new(vec![], MAX_MIN_INTERVAL_MS + 1),
            Err(ScopeModelError::InvalidMinInterval {
                value: MAX_MIN_INTERVAL_MS + 1,
                maximum: MAX_MIN_INTERVAL_MS,
            })
        );
    }

    #[test]
    fn network_targets_are_validated_and_canonicalized() {
        let target = NetworkTarget::new("API.Example.Test.", 443, NetworkTransport::Tls)
            .expect("valid target");
        assert_eq!(target.host(), "api.example.test");
        assert_eq!(target.port(), 443);
        assert_eq!(target.transport(), NetworkTransport::Tls);
        assert_eq!(target.to_string(), "api.example.test:443 (tls)");

        let ip_target =
            NetworkTarget::new("192.0.2.10", 22, NetworkTransport::Tcp).expect("valid ip target");
        assert_eq!(ip_target.host(), "192.0.2.10");

        assert!(NetworkTarget::new("not a host", 80, NetworkTransport::Tcp).is_err());
        assert!(NetworkTarget::new("127.0.0.1", 0, NetworkTransport::Tcp).is_err());

        let scope = NetworkScope::new(
            vec![grant("192.0.2.0/24", &["22"], &[NetworkTransport::Tcp])],
            0,
        )
        .expect("valid scope");
        assert!(scope.authorize_target(&ip_target).is_ok());
        let denied =
            NetworkTarget::new("192.0.3.10", 22, NetworkTransport::Tcp).expect("valid target");
        assert!(scope.authorize_target(&denied).is_err());
    }
}
