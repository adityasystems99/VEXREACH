use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use private_relay_protocol::MAX_TARGET_ADDR_LEN;
use tokio::net::lookup_host;

use crate::config::validate_host_port;
use crate::error::NetworkError;

/// AWS EC2 IPv6 Instance Metadata Service endpoint (`fd00:ec2::254`). It sits inside the
/// unique-local range, so it is denied explicitly even when the private-target test
/// exception is active.
const AWS_IMDS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Bounded, privacy-safe classification of a destination policy denial, used only for
/// low-cardinality metrics. It never carries the destination itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationDenialReason {
    /// Target string failed syntactic validation.
    Malformed,
    /// Target is syntactically valid but not in the explicit exit allowlist.
    NotAllowlisted,
    /// A resolved address fell in a loopback/private/reserved/metadata range.
    AddressRange,
    /// DNS resolution failed or returned no addresses (fail closed).
    DnsFailure,
}

impl DestinationDenialReason {
    /// Stable Prometheus label value.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::NotAllowlisted => "not_allowlisted",
            Self::AddressRange => "address_range",
            Self::DnsFailure => "dns_failure",
        }
    }
}

/// Exit outbound policy enforcing controlled destinations and SSRF IP blocklists (`THREAT_MODEL` Threat 3 / `KI-05`).
///
/// Test exceptions (`allow_loopback_for_test`, `allow_private_targets_for_test`) are inert
/// unless `allowed_targets` is non-empty, so a stray test flag can never open the exit to
/// arbitrary loopback or RFC1918 services. Link-local/metadata addresses are never permitted.
#[derive(Debug, Clone, Default)]
pub struct DestinationPolicy {
    pub allow_loopback_for_test: bool,
    /// Strictly opt-in allowance for isolated local Docker bridge RFC1918 container networks.
    /// Requires non-empty explicit `allowed_targets`; NEVER permits loopback or `169.254.0.0/16` metadata IPs.
    pub allow_private_targets_for_test: bool,
    pub allowed_targets: Vec<String>,
}

/// Upper bound on validated addresses the Exit will try for one request (`SEC-205`).
pub const MAX_CONNECT_CANDIDATES: usize = 4;

impl DestinationPolicy {
    /// Resolves `target` (`host:port`) once at Exit, enforces allowlist & SSRF checks on EVERY
    /// returned IP, and returns the exact validated `SocketAddr` for `TcpStream::connect` (`KI-05`).
    pub async fn resolve_and_validate(&self, target: &str) -> Result<SocketAddr, NetworkError> {
        self.evaluate(target).await.map_err(|(_, err)| err)
    }

    /// Same as [`Self::resolve_and_validate`] but also reports a bounded denial reason for
    /// metrics. The returned address is the exact one that must be used for the connection.
    pub async fn evaluate(
        &self,
        target: &str,
    ) -> Result<SocketAddr, (DestinationDenialReason, NetworkError)> {
        self.check_target_syntax_and_allowlist(target)?;

        let resolved: Vec<SocketAddr> = lookup_host(target)
            .await
            .map_err(|_| {
                (
                    DestinationDenialReason::DnsFailure,
                    NetworkError::DnsResolutionFailed,
                )
            })?
            .collect();

        self.validate_resolved(&resolved)
    }

    /// Syntactic and allowlist checks performed before any DNS query.
    pub fn check_target_syntax_and_allowlist(
        &self,
        target: &str,
    ) -> Result<(), (DestinationDenialReason, NetworkError)> {
        if target.is_empty()
            || target.len() > MAX_TARGET_ADDR_LEN
            || target.contains('%')
            || target.chars().any(|c| c.is_control() || c.is_whitespace())
            || validate_host_port(target).is_err()
        {
            return Err((
                DestinationDenialReason::Malformed,
                NetworkError::PolicyDenied("malformed target address".into()),
            ));
        }

        if !self.allowed_targets.is_empty() && !self.allowed_targets.iter().any(|a| a == target) {
            return Err((
                DestinationDenialReason::NotAllowlisted,
                NetworkError::PolicyDenied(
                    "destination is not in controlled exit allowlist".into(),
                ),
            ));
        }
        Ok(())
    }

    /// Like [`Self::evaluate`] but returns every validated address (deduplicated, answer order
    /// kept, at most [`MAX_CONNECT_CANDIDATES`]) so the Exit can fail over between them
    /// (`SEC-205`). The whole answer set is still validated: one forbidden address denies all.
    pub async fn evaluate_all(
        &self,
        target: &str,
    ) -> Result<Vec<SocketAddr>, (DestinationDenialReason, NetworkError)> {
        self.check_target_syntax_and_allowlist(target)?;
        let resolved: Vec<SocketAddr> = lookup_host(target)
            .await
            .map_err(|_| {
                (
                    DestinationDenialReason::DnsFailure,
                    NetworkError::DnsResolutionFailed,
                )
            })?
            .collect();
        self.validate_resolved_all(&resolved)
    }

    /// Validates the whole answer set and returns the connect candidates (see [`Self::evaluate_all`]).
    pub fn validate_resolved_all(
        &self,
        resolved: &[SocketAddr],
    ) -> Result<Vec<SocketAddr>, (DestinationDenialReason, NetworkError)> {
        self.validate_resolved(resolved)?;
        let mut out: Vec<SocketAddr> = Vec::with_capacity(MAX_CONNECT_CANDIDATES);
        for addr in resolved {
            if !out.contains(addr) {
                out.push(*addr);
                if out.len() == MAX_CONNECT_CANDIDATES {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Validates a full DNS answer set. Every address must pass; an empty set fails closed.
    /// Split out from DNS so rebinding-style mixed answers can be tested without a resolver.
    pub fn validate_resolved(
        &self,
        resolved: &[SocketAddr],
    ) -> Result<SocketAddr, (DestinationDenialReason, NetworkError)> {
        let Some(first) = resolved.first() else {
            return Err((
                DestinationDenialReason::DnsFailure,
                NetworkError::DnsResolutionFailed,
            ));
        };
        for addr in resolved {
            self.validate_ip(addr.ip())
                .map_err(|e| (DestinationDenialReason::AddressRange, e))?;
        }
        Ok(*first)
    }

    fn test_exceptions_scoped(&self) -> bool {
        !self.allowed_targets.is_empty()
    }

    /// Synchronously validates an `IpAddr` against private, loopback, link-local, and multicast ranges.
    pub fn validate_ip(&self, ip: IpAddr) -> Result<(), NetworkError> {
        match ip {
            IpAddr::V4(v4) => self.validate_ipv4(v4),
            IpAddr::V6(v6) => self.validate_ipv6(v6),
        }
    }

    fn validate_ipv4(&self, ip: Ipv4Addr) -> Result<(), NetworkError> {
        let octets = ip.octets();
        let is_loopback = octets[0] == 127;
        if is_loopback {
            if self.allow_loopback_for_test && self.test_exceptions_scoped() {
                return Ok(());
            }
            return Err(NetworkError::PolicyDenied("loopback IPv4 denied".into()));
        }

        let is_cgnat = octets[0] == 100 && (octets[1] & 0xC0) == 64;
        let is_this_network = octets[0] == 0;
        let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
        let is_ietf_prot = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
        let private_permitted =
            ip.is_private() && self.allow_private_targets_for_test && self.test_exceptions_scoped();
        if is_this_network
            || ip.is_unspecified()
            || (ip.is_private() && !private_permitted)
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_documentation()
            || is_cgnat
            || is_benchmark
            || is_ietf_prot
            || octets[0] >= 240
        {
            return Err(NetworkError::PolicyDenied(
                "private or reserved IPv4 denied".into(),
            ));
        }

        Ok(())
    }

    fn validate_ipv6(&self, ip: Ipv6Addr) -> Result<(), NetworkError> {
        if ip == AWS_IMDS_V6 {
            return Err(NetworkError::PolicyDenied(
                "cloud metadata IPv6 denied".into(),
            ));
        }
        if ip.is_loopback() {
            if self.allow_loopback_for_test && self.test_exceptions_scoped() {
                return Ok(());
            }
            return Err(NetworkError::PolicyDenied("loopback IPv6 denied".into()));
        }

        // Convert both IPv4-mapped (`::ffff:0:0/96`) and deprecated IPv4-compatible (`::/96`)
        // addresses to IPv4 so loopback/private/metadata IPv4 rules cannot be bypassed via `::127.0.0.1`.
        if !ip.is_unspecified() {
            if let Some(embedded_v4) = ip.to_ipv4() {
                return self.validate_ipv4(embedded_v4);
            }
        }

        let segments = ip.segments();
        let is_discard =
            segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0;
        let is_nat64 = segments[0] == 0x0064 && segments[1] == 0xff9b;
        let is_teredo = segments[0] == 0x2001 && segments[1] == 0x0000;
        let is_benchmark_v6 =
            segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000;
        let is_doc = segments[0] == 0x2001 && segments[1] == 0x0db8;
        let is_doc_rfc9637 = segments[0] == 0x3fff && (segments[1] & 0xf000) == 0x0000;
        let is_orchid = segments[0] == 0x2001
            && ((segments[1] & 0xfff0) == 0x0010 || (segments[1] & 0xfff0) == 0x0020);
        let is_6to4 = segments[0] == 0x2002;
        let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;
        let ula_permitted =
            is_unique_local && self.allow_private_targets_for_test && self.test_exceptions_scoped();
        let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
        let is_site_local = (segments[0] & 0xffc0) == 0xfec0;
        let is_ipv4_translated =
            segments[0..4] == [0, 0, 0, 0] && segments[4] == 0xffff && segments[5] == 0;

        if ip.is_unspecified()
            || ip.is_multicast()
            || is_discard
            || is_nat64
            || is_teredo
            || is_benchmark_v6
            || is_doc
            || is_doc_rfc9637
            || is_orchid
            || is_6to4
            || (is_unique_local && !ula_permitted)
            || is_link_local
            || is_site_local
            || is_ipv4_translated
        {
            return Err(NetworkError::PolicyDenied(
                "private or reserved IPv6 denied".into(),
            ));
        }

        Ok(())
    }
}
