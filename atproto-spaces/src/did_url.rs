//! WASM-compatible `did:plc:` and `did:web:` URL validation and IP/host filtering.
//!
//! Shared between `atproto-spaces` (`HttpDidResolver`) and `atproto-spacesd` so that
//! disallowed IP literals, private/reserved hosts, query strings, fragments, userinfo,
//! and non-443 ports are rejected consistently before any network request is made.
//! This module has no native socket or DNS dependencies.

use crate::did_resolver::DEFAULT_PLC_DIRECTORY_URL;
use crate::{is_valid_did, Result, SpacesError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const RESERVED_TLDS: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "arpa",
    "home",
    "lan",
    "intranet",
];

/// Returns `true` if `ip` is in a non-global, private, loopback, link-local,
/// CGNAT, unspecified, multicast, documentation, reserved, or IPv4-mapped IPv6 range.
pub fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_global_ipv4(v4),
        IpAddr::V6(v6) => is_non_global_ipv6(v6),
    }
}

fn is_non_global_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback() // 127.0.0.0/8
        || v4.is_private() // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
        || v4.is_link_local() // 169.254.0.0/16
        || v4.is_unspecified() // 0.0.0.0
        || octets[0] == 0 // 0.0.0.0/8 ("this network")
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // 100.64.0.0/10 (CGNAT)
        || v4.is_broadcast() // 255.255.255.255
        || v4.is_multicast() // 224.0.0.0/4
        || v4.is_documentation() // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18) // 198.18.0.0/15 (benchmarking)
        || octets[0] >= 240 // 240.0.0.0/4 (reserved)
}

fn is_non_global_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback() // ::1
        || v6.is_unspecified() // ::
        || v6.is_multicast() // ff00::/8
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 (ULA)
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 (deprecated site-local)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 (documentation)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0]) // 64:ff9b::/96 (NAT64 well-known)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001) // 64:ff9b:1::/48 (NAT64 local-use)
        || v6.to_ipv4_mapped().is_some() // ::ffff:0:0/96 (IPv4-mapped IPv6)
        || v6.to_ipv4().is_some() // ::a.b.c.d (deprecated IPv4-compatible IPv6)
}

/// Returns `true` if `host_with_optional_port` refers to a loopback, private,
/// non-global IP literal (IPv4 or bracketed/unbracketed IPv6), or reserved domain.
pub fn is_loopback_or_private_host(host_with_optional_port: &str) -> bool {
    let trimmed = host_with_optional_port.trim();
    if trimmed.is_empty() {
        return true;
    }

    // Handle bracketed IPv6 literals such as `[::1]`, `[::1]:8080`, `[fc00::1]`.
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some((inside, rest)) = after_open.split_once(']') else {
            return true; // malformed bracketed host
        };
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return true;
            };
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return true;
            }
        }
        let addr_str = inside.split('%').next().unwrap_or(inside);
        return match addr_str.parse::<Ipv6Addr>() {
            Ok(v6) => is_non_global_ipv6(v6),
            Err(_) => true,
        };
    }

    // Handle unbracketed IPv4 or IPv6 literals directly before splitting on ':'.
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return is_non_global_ip(ip);
    }

    // Strip a single trailing `:port` (e.g. `127.0.0.1:8080` or `localhost:3000`).
    let host_part = if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if !h.contains(':') && !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit())
        {
            h
        } else {
            // Multiple colons (unparsed IPv6, e.g. with zone ID) or invalid port.
            let no_zone = trimmed.split('%').next().unwrap_or(trimmed);
            if let Ok(ip) = no_zone.parse::<IpAddr>() {
                return is_non_global_ip(ip);
            }
            return true;
        }
    } else {
        trimmed
    };

    let host = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return true;
    }

    // Parse with the WHATWG URL host parser so non-canonical IPv4 literals
    // (hex `169.254.169.0xfe`, octal `0177.0.0.1`, shorthand `127.1`, integer
    // `0x7f000001` / `2130706433`) are normalized identically to `reqwest`/`url`.
    match url::Host::parse(&host) {
        Ok(url::Host::Ipv4(v4)) => is_non_global_ipv4(v4),
        Ok(url::Host::Ipv6(v6)) => is_non_global_ipv6(v6),
        Ok(url::Host::Domain(domain)) => {
            let labels: Vec<&str> = domain.split('.').collect();
            if labels.first().copied() == Some("localhost") {
                return true;
            }
            if labels.last().is_some_and(|tld| RESERVED_TLDS.contains(tld)) {
                return true;
            }
            false
        }
        Err(_) => true,
    }
}

/// Returns `true` if `host` is an explicit loopback target (`localhost`, `127.0.0.0/8`, or `::1`).
///
/// IPv4-mapped IPv6 addresses such as `[::ffff:127.0.0.1]` and subdomains such as `sub.localhost`
/// return `false`.
fn is_explicit_loopback_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Ipv4(v4) => v4.is_loopback(),
        url::Host::Ipv6(v6) => v6.is_loopback(),
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
    }
}

/// Validate a service or notification endpoint URL using strict public HTTPS rules
/// (`allow_insecure_loopback = false`).
pub fn validate_public_https_endpoint_url(raw: &str) -> Result<String> {
    validate_service_endpoint_url(raw, false)
}

/// Validate and normalize a Space service or notification endpoint URL.
///
/// By default (`allow_insecure_loopback == false`):
/// - Requires the `https` scheme and default port 443 (omitted or explicit `:443`).
/// - Rejects control characters, whitespace, backslashes, embedded userinfo, query strings,
///   and fragments.
/// - Rejects loopback, private, link-local (including cloud metadata `169.254.169.254`),
///   CGNAT, unspecified, multicast, documentation, reserved, NAT64, and IPv4-mapped IPv6
///   addresses via [`is_non_global_ip`].
/// - Rejects reserved domains (`localhost`, `.local`, `.internal`, `.arpa`, `.home`, `.lan`,
///   `.intranet`) via [`is_loopback_or_private_host`] and single-label domains.
///
/// When `allow_insecure_loopback == true`:
/// - Permits `http://` (or `https://`) with any non-zero port ONLY for explicit loopback
///   targets (`localhost`, `127.0.0.0/8`, `[::1]`).
/// - All non-loopback private, link-local, CGNAT, metadata, and reserved hosts remain rejected.
///
/// Returns the normalized URL string with trailing `/` characters removed.
pub fn validate_service_endpoint_url(raw: &str, allow_insecure_loopback: bool) -> Result<String> {
    if raw.is_empty() || raw.contains('\\') || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(SpacesError::DidResolution(format!(
            "invalid endpoint URL: {raw}"
        )));
    }

    let parsed = url::Url::parse(raw)
        .map_err(|_| SpacesError::DidResolution(format!("invalid endpoint URL: {raw}")))?;

    if parsed.cannot_be_a_base() {
        return Err(SpacesError::DidResolution(format!(
            "endpoint URL cannot be a base: {raw}"
        )));
    }

    // Reject embedded userinfo, including empty `@` authority prefixes.
    let authority_has_at = raw
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest).contains('@'))
        .unwrap_or(false);
    if authority_has_at || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SpacesError::DidResolution(format!(
            "userinfo not allowed in endpoint URL: {raw}"
        )));
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SpacesError::DidResolution(format!(
            "query string and fragment not allowed in endpoint URL: {raw}"
        )));
    }

    let scheme = parsed.scheme();
    if scheme != "https" && !(allow_insecure_loopback && scheme == "http") {
        return Err(SpacesError::DidResolution(format!(
            "endpoint URL must use https://: {raw}"
        )));
    }

    let Some(host) = parsed.host() else {
        return Err(SpacesError::DidResolution(format!(
            "endpoint URL missing host: {raw}"
        )));
    };

    let is_loopback = is_explicit_loopback_host(&host);
    if scheme == "http" {
        if !allow_insecure_loopback || !is_loopback {
            return Err(SpacesError::DidResolution(format!(
                "insecure http:// endpoint only allowed for explicit loopback hosts: {raw}"
            )));
        }
        if parsed.port_or_known_default().is_none_or(|p| p == 0) {
            return Err(SpacesError::DidResolution(format!(
                "endpoint URL must use a non-zero port: {raw}"
            )));
        }
    } else if allow_insecure_loopback && is_loopback {
        if parsed.port_or_known_default().is_none_or(|p| p == 0) {
            return Err(SpacesError::DidResolution(format!(
                "endpoint URL must use a non-zero port: {raw}"
            )));
        }
    } else {
        // Public HTTPS endpoint: default port 443 only (`url::Url` normalizes `:443` to `None`).
        if parsed.port().is_some() {
            return Err(SpacesError::DidResolution(format!(
                "non-443 port not allowed in public endpoint URL: {raw}"
            )));
        }
        match host {
            url::Host::Ipv4(v4) => {
                if is_non_global_ip(IpAddr::V4(v4)) {
                    return Err(SpacesError::DidResolution(format!(
                        "non-global IPv4 address not allowed in endpoint URL: {raw}"
                    )));
                }
            }
            url::Host::Ipv6(v6) => {
                if is_non_global_ip(IpAddr::V6(v6)) {
                    return Err(SpacesError::DidResolution(format!(
                        "non-global IPv6 address not allowed in endpoint URL: {raw}"
                    )));
                }
            }
            url::Host::Domain(domain) => {
                if is_loopback_or_private_host(domain) {
                    return Err(SpacesError::DidResolution(format!(
                        "loopback, private, or reserved host not allowed in endpoint URL: {raw}"
                    )));
                }
                let trimmed = domain.trim_end_matches('.');
                let labels: Vec<&str> = trimmed.split('.').collect();
                if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
                    return Err(SpacesError::DidResolution(format!(
                        "single-label or malformed host not allowed in endpoint URL: {raw}"
                    )));
                }
            }
        }
    }

    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Validate `did` and return its canonical HTTPS DID document URL using the default
/// PLC directory (`https://plc.directory`) and strict public host rules.
pub fn did_document_url(did: &str) -> Result<String> {
    did_resolution_url(did, DEFAULT_PLC_DIRECTORY_URL, false)
}

/// Validate `did` (`did:plc:` or `did:web:`) and compute its DID document resolution URL.
///
/// By default (`allow_insecure_http_did_web == false`):
/// - Rejects query strings, fragments, userinfo, control characters, and invalid DID syntax.
/// - `did:plc:` requires a 24-character lowercase base32 (`[a-z2-7]`) identifier.
/// - `did:web:` rejects subpaths (unescaped `:`), IPv4/IPv6 literals, single-label hosts,
///   reserved domains (`localhost`, `.local`, `.internal`, `.arpa`, `.home`, `.lan`,
///   `.intranet`), numeric hosts/TLDs, and any port other than explicit `%3A443`/`%3a443`.
///
/// When `allow_insecure_http_did_web == true`:
/// - Permits `http://` resolution ONLY for explicit loopback targets (`localhost`,
///   `127.0.0.0/8`, `[::1]`) with an optional valid port (`1..=65535`).
/// - Non-loopback private ranges, metadata IPs, reserved domains, and non-443 public
///   ports remain rejected.
pub fn did_resolution_url(
    did: &str,
    plc_directory_url: &str,
    allow_insecure_http_did_web: bool,
) -> Result<String> {
    if did.contains('?')
        || did.contains('#')
        || did.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !is_valid_did(did)
    {
        return Err(SpacesError::InvalidDid(did.to_string()));
    }

    if let Some(plc_id) = did.strip_prefix("did:plc:") {
        if plc_id.len() != 24
            || !plc_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        {
            return Err(SpacesError::InvalidDid(format!(
                "invalid did:plc identifier: {did}"
            )));
        }
        return Ok(format!(
            "{}/did:plc:{plc_id}",
            plc_directory_url.trim_end_matches('/')
        ));
    }

    let Some(web_specific) = did.strip_prefix("did:web:") else {
        return Err(SpacesError::DidResolution(format!(
            "unsupported DID method: {did}"
        )));
    };

    if web_specific.is_empty() {
        return Err(SpacesError::InvalidDid("empty did:web authority".into()));
    }

    // Subpath did:web identifiers (unescaped `:`) are not supported in ATProto.
    if web_specific.contains(':') {
        return Err(SpacesError::InvalidDid(
            "subpath did:web identifiers are not supported in ATProto".into(),
        ));
    }

    if web_specific.contains('@')
        || web_specific.contains('/')
        || web_specific.contains('\\')
        || web_specific.contains('?')
        || web_specific.contains('#')
    {
        return Err(SpacesError::DidResolution(format!(
            "disallowed did:web host: {did}"
        )));
    }

    if allow_insecure_http_did_web {
        if let Some(loopback_url) = try_insecure_loopback_url(web_specific) {
            return Ok(loopback_url);
        }
    }

    let raw_host_decoded = if let Some(h) = web_specific
        .strip_suffix("%3A443")
        .or_else(|| web_specific.strip_suffix("%3a443"))
    {
        h
    } else if web_specific.contains('%') {
        return Err(SpacesError::DidResolution(format!(
            "disallowed port or percent-encoding in did:web host: {did}"
        )));
    } else {
        web_specific
    };

    if raw_host_decoded.is_empty()
        || raw_host_decoded.len() > 253
        || raw_host_decoded.contains('@')
        || raw_host_decoded.contains('/')
        || raw_host_decoded.contains('\\')
        || raw_host_decoded.contains('?')
        || raw_host_decoded.contains('#')
        || raw_host_decoded.starts_with('[')
        || raw_host_decoded.ends_with(']')
        || raw_host_decoded.parse::<IpAddr>().is_ok()
    {
        return Err(SpacesError::DidResolution(format!(
            "disallowed did:web host: {did}"
        )));
    }

    let host_lower = raw_host_decoded.to_ascii_lowercase();
    let labels: Vec<&str> = host_lower.split('.').collect();
    if labels.len() < 2 {
        return Err(SpacesError::DidResolution(format!(
            "single-label did:web host rejected: {did}"
        )));
    }
    if labels.last().is_some_and(|tld| RESERVED_TLDS.contains(tld))
        || labels.first().copied() == Some("localhost")
    {
        return Err(SpacesError::DidResolution(format!(
            "local or reserved did:web host rejected: {did}"
        )));
    }
    if labels
        .iter()
        .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(SpacesError::DidResolution(format!(
            "numeric did:web host rejected: {did}"
        )));
    }
    if labels
        .last()
        .is_some_and(|tld| tld.as_bytes().first().is_some_and(u8::is_ascii_digit))
    {
        return Err(SpacesError::DidResolution(format!(
            "numeric-leading did:web top-level label rejected: {did}"
        )));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(SpacesError::DidResolution(format!(
                "invalid DNS label in did:web host: {did}"
            )));
        }
    }

    let candidate = format!("https://{host_lower}/.well-known/did.json");
    let parsed = url::Url::parse(&candidate)
        .map_err(|_| SpacesError::DidResolution(format!("invalid did:web URL: {did}")))?;
    let host_is_unchanged_domain =
        matches!(parsed.host(), Some(url::Host::Domain(d)) if d == host_lower);
    if !host_is_unchanged_domain
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(SpacesError::DidResolution(format!(
            "disallowed did:web host after URL normalization: {did}"
        )));
    }

    Ok(candidate)
}

/// If `web_specific` represents an explicit loopback target (`localhost`, `127.0.0.0/8`,
/// or `[::1]`) with an optional valid non-zero port, return its `http://` DID document URL.
fn try_insecure_loopback_url(web_specific: &str) -> Option<String> {
    let decoded = web_specific
        .replace("%3A", ":")
        .replace("%3a", ":")
        .replace("%5B", "[")
        .replace("%5b", "[")
        .replace("%5D", "]")
        .replace("%5d", "]");
    if decoded.contains('%') {
        return None;
    }

    let (host, port) = if let Some(after_open) = decoded.strip_prefix('[') {
        let (inside, rest) = after_open.split_once(']')?;
        let port = if rest.is_empty() {
            None
        } else {
            let p = rest.strip_prefix(':')?.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        let v6 = inside.parse::<Ipv6Addr>().ok()?;
        if !v6.is_loopback() {
            return None;
        }
        (format!("[{v6}]"), port)
    } else {
        let (host_part, port) = if let Some((h, port_str)) = decoded.rsplit_once(':') {
            if h.contains(':') {
                return None;
            }
            let p = port_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            (h, Some(p))
        } else {
            (decoded.as_str(), None)
        };
        if host_part.eq_ignore_ascii_case("localhost") {
            ("localhost".to_string(), port)
        } else {
            let ip = host_part.parse::<IpAddr>().ok()?;
            if !ip.is_loopback() {
                return None;
            }
            match ip {
                IpAddr::V4(v4) => (v4.to_string(), port),
                IpAddr::V6(v6) => (format!("[{v6}]"), port),
            }
        }
    };

    match port {
        Some(p) => Some(format!("http://{host}:{p}/.well-known/did.json")),
        None => Some(format!("http://{host}/.well-known/did.json")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plc_resolves_only_valid_base32_ids() {
        assert_eq!(
            did_document_url("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap(),
            "https://plc.directory/did:plc:z72i7hdynmk6r22z27h6tvur"
        );
        assert_eq!(
            did_resolution_url(
                "did:plc:z72i7hdynmk6r22z27h6tvur",
                "https://plc.example.org/",
                false
            )
            .unwrap(),
            "https://plc.example.org/did:plc:z72i7hdynmk6r22z27h6tvur"
        );
        for bad in [
            "did:plc:",
            "did:plc:short",
            "did:plc:Z72I7HDYNMK6R22Z27H6TVUR",
            "did:plc:z72i7hdynmk6r22z27h6tvu1",
            "did:plc:z72i7hdynmk6r22z27h6tvurz",
            "did:plc:z72i7hdynmk6r22z27h6t/ur",
            "did:plc:z72i7hdynmk6r22z27h6tvur#atproto",
            "did:plc:z72i7hdynmk6r22z27h6tvur?foo=bar",
        ] {
            assert!(did_document_url(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn web_accepts_public_hosts_and_explicit_port_443() {
        assert_eq!(
            did_document_url("did:web:spaces.catbird.blue").unwrap(),
            "https://spaces.catbird.blue/.well-known/did.json"
        );
        assert_eq!(
            did_document_url("did:web:Example.COM%3A443").unwrap(),
            "https://example.com/.well-known/did.json"
        );
        assert_eq!(
            did_document_url("did:web:Example.COM%3a443").unwrap(),
            "https://example.com/.well-known/did.json"
        );
    }

    #[test]
    fn web_rejects_private_ip_literals_reserved_domains_and_non_443_ports() {
        for bad in [
            "did:web:169.254.169.254",
            "did:web:10.0.0.1",
            "did:web:172.16.0.1",
            "did:web:192.168.1.1",
            "did:web:100.64.0.1",
            "did:web:127.0.0.1",
            "did:web:127.0.0.2",
            "did:web:0.0.0.0",
            "did:web:93.184.216.34",
            "did:web:[::1]",
            "did:web:%5B%3A%3A1%5D",
            "did:web:[fc00::1]",
            "did:web:%5Bfc00%3A%3A1%5D",
            "did:web:[fe80::1]",
            "did:web:%5Bfe80%3A%3A1%5D",
            "did:web:[::ffff:127.0.0.1]",
            "did:web:%5B%3A%3Affff%3A127.0.0.1%5D",
            "did:web:[::ffff:169.254.169.254]",
            "did:web:%5B%3A%3Affff%3A169.254.169.254%5D",
            "did:web:localhost",
            "did:web:localhost%3A3001",
            "did:web:localhost.example",
            "did:web:sub.localhost",
            "did:web:printer",
            "did:web:router.local",
            "did:web:db.internal",
            "did:web:1.1.1.1.in-addr.arpa",
            "did:web:nas.home",
            "did:web:nas.lan",
            "did:web:portal.intranet",
            "did:web:0x7f.1",
            "did:web:127.1",
            "did:web:169.254.169.0xfe",
            "did:web:127.0x1",
            "did:web:0x7f.0x0.0x0.0x1",
            "did:web:10.0x1",
            "did:web:0177.0.0.1",
            "did:web:2130706433",
            "did:web:example.com%3A80",
            "did:web:example.com%3A8080",
            "did:web:example.com%3A8443",
            "did:web:user@example.com",
            "did:web:example.com?x=1",
            "did:web:example.com#frag",
            "did:web:example.com:user:alice",
            "did:web:",
            "did:key:z6Mkexample",
            "https://example.com",
        ] {
            assert!(did_document_url(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn insecure_http_did_web_allows_only_loopback_and_still_blocks_private_ranges() {
        assert_eq!(
            did_resolution_url("did:web:127.0.0.1%3A4100", DEFAULT_PLC_DIRECTORY_URL, true)
                .unwrap(),
            "http://127.0.0.1:4100/.well-known/did.json"
        );
        assert_eq!(
            did_resolution_url("did:web:127.0.0.2", DEFAULT_PLC_DIRECTORY_URL, true).unwrap(),
            "http://127.0.0.2/.well-known/did.json"
        );
        assert_eq!(
            did_resolution_url("did:web:localhost%3A8080", DEFAULT_PLC_DIRECTORY_URL, true)
                .unwrap(),
            "http://localhost:8080/.well-known/did.json"
        );
        assert_eq!(
            did_resolution_url(
                "did:web:%5B%3A%3A1%5D%3A8080",
                DEFAULT_PLC_DIRECTORY_URL,
                true
            )
            .unwrap(),
            "http://[::1]:8080/.well-known/did.json"
        );
        // Public hosts still resolve over HTTPS.
        assert_eq!(
            did_resolution_url("did:web:example.com", DEFAULT_PLC_DIRECTORY_URL, true).unwrap(),
            "https://example.com/.well-known/did.json"
        );
        // Non-loopback private/metadata/reserved hosts remain blocked even when enabled.
        for bad in [
            "did:web:169.254.169.254",
            "did:web:10.0.0.1",
            "did:web:172.16.0.1",
            "did:web:192.168.1.1",
            "did:web:100.64.0.1",
            "did:web:%5Bfc00%3A%3A1%5D",
            "did:web:%5Bfe80%3A%3A1%5D",
            "did:web:%5B%3A%3Affff%3A127.0.0.1%5D",
            "did:web:%5B%3A%3Affff%3A169.254.169.254%5D",
            "did:web:db.internal",
            "did:web:169.254.169.0xfe",
            "did:web:127.0x1",
            "did:web:0x7f.0x0.0x0.0x1",
            "did:web:10.0x1",
            "did:web:0177.0.0.1",
            "did:web:127.1",
            "did:web:2130706433",
            "did:web:example.com%3A8080",
        ] {
            assert!(
                did_resolution_url(bad, DEFAULT_PLC_DIRECTORY_URL, true).is_err(),
                "{bad} must remain rejected even with allow_insecure_http_did_web=true"
            );
        }
    }

    #[test]
    fn is_loopback_or_private_host_handles_bracketed_ipv6_and_all_private_ranges() {
        for private in [
            "169.254.169.254",
            "169.254.169.254:80",
            "169.254.169.0xfe",
            "127.1",
            "0x7f000001",
            "64:ff9b::169.254.169.254",
            "[64:ff9b::169.254.169.254]",
            "[64:ff9b:1::10.0.0.1]",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "127.0.0.1",
            "127.0.0.2",
            "127.0.0.1:8080",
            "[::1]",
            "[::1]:8080",
            "::1",
            "[::]",
            "[fc00::1]",
            "[fc00::1]:443",
            "[fd12:3456:789a::1]",
            "[fe80::1]",
            "[fe80::1%eth0]",
            "[ff02::1]",
            "[::ffff:127.0.0.1]",
            "[::ffff:169.254.169.254]",
            "[::ffff:10.0.0.1]",
            "localhost",
            "localhost:3000",
            "sub.localhost",
            "router.local",
            "db.internal",
            "1.1.1.1.in-addr.arpa",
            "nas.home",
            "nas.lan",
            "app.intranet",
        ] {
            assert!(
                is_loopback_or_private_host(private),
                "{private} must be classified as loopback/private"
            );
        }

        for public in [
            "example.com",
            "example.com:443",
            "93.184.216.34",
            "93.184.216.34:443",
            "[2606:2800:220:1:248:1893:25c8:1946]",
            "[2606:2800:220:1:248:1893:25c8:1946]:443",
        ] {
            assert!(
                !is_loopback_or_private_host(public),
                "{public} must be classified as public"
            );
        }
    }

    #[test]
    fn validate_service_endpoint_url_accepts_public_https_and_normalizes_slashes() {
        assert_eq!(
            validate_public_https_endpoint_url("https://spaces.catbird.blue").unwrap(),
            "https://spaces.catbird.blue"
        );
        assert_eq!(
            validate_public_https_endpoint_url("https://spaces.catbird.blue/").unwrap(),
            "https://spaces.catbird.blue"
        );
        assert_eq!(
            validate_public_https_endpoint_url("https://Spaces.Catbird.BLUE:443///").unwrap(),
            "https://spaces.catbird.blue"
        );
        assert_eq!(
            validate_public_https_endpoint_url("https://pds.example.com/base/").unwrap(),
            "https://pds.example.com/base"
        );
        assert_eq!(
            validate_public_https_endpoint_url("https://93.184.216.34/").unwrap(),
            "https://93.184.216.34"
        );
        assert_eq!(
            validate_public_https_endpoint_url("https://[2606:2800:220:1:248:1893:25c8:1946]:443")
                .unwrap(),
            "https://[2606:2800:220:1:248:1893:25c8:1946]"
        );
    }

    #[test]
    fn validate_service_endpoint_url_rejects_unsafe_schemes_hosts_userinfo_and_ports() {
        for bad in [
            "",
            "   ",
            "http://example.com",
            "http://127.0.0.1:4100",
            "http://localhost:8080",
            "http://[::1]:8080",
            "ftp://example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            // Cloud metadata & link-local
            "https://169.254.169.254",
            "https://169.254.169.254/latest/meta-data",
            "https://169.254.169.0xfe",
            // RFC 1918 & CGNAT & unspecified & loopback
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://100.64.0.1",
            "https://0.0.0.0",
            "https://127.0.0.1",
            "https://127.0.0.2",
            "https://127.1",
            "https://0177.0.0.1",
            "https://2130706433",
            // IPv6 loopback, ULA, link-local, IPv4-mapped, NAT64
            "https://[::1]",
            "https://[::]",
            "https://[fc00::1]",
            "https://[fd12:3456:789a::1]",
            "https://[fe80::1]",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:169.254.169.254]",
            "https://[::ffff:10.0.0.1]",
            "https://[64:ff9b::169.254.169.254]",
            // Reserved TLDs & single-label hosts
            "https://localhost",
            "https://localhost.",
            "https://sub.localhost",
            "https://router.local",
            "https://metadata.google.internal",
            "https://db.internal",
            "https://1.1.1.1.in-addr.arpa",
            "https://nas.home",
            "https://nas.lan",
            "https://portal.intranet",
            "https://metadata",
            "https://intranet",
            "https://single.",
            // Embedded userinfo
            "https://user@example.com",
            "https://user:pass@example.com",
            "https://:pass@example.com",
            "https://@example.com",
            // Query strings & fragments
            "https://example.com?foo=bar",
            "https://example.com?",
            "https://example.com#frag",
            "https://example.com#",
            // Non-443 ports
            "https://example.com:80",
            "https://example.com:8080",
            "https://example.com:8443",
            "https://example.com:0",
            // Control chars / whitespace / backslash
            "https://example.com/path with spaces",
            "https://example.com\n",
            "https://example.com\\@169.254.169.254",
        ] {
            assert!(
                validate_public_https_endpoint_url(bad).is_err(),
                "{bad} must be rejected by strict public HTTPS validation"
            );
        }
    }

    #[test]
    fn validate_service_endpoint_url_loopback_opt_in_allows_only_explicit_loopback() {
        assert_eq!(
            validate_service_endpoint_url("http://127.0.0.1:4100/", true).unwrap(),
            "http://127.0.0.1:4100"
        );
        assert_eq!(
            validate_service_endpoint_url("http://127.0.0.2:9000", true).unwrap(),
            "http://127.0.0.2:9000"
        );
        assert_eq!(
            validate_service_endpoint_url("http://localhost:8080/", true).unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            validate_service_endpoint_url("http://[::1]:8080", true).unwrap(),
            "http://[::1]:8080"
        );
        assert_eq!(
            validate_service_endpoint_url("https://127.0.0.1:8443/", true).unwrap(),
            "https://127.0.0.1:8443"
        );
        // Public HTTPS still works and normalizes when loopback opt-in is enabled.
        assert_eq!(
            validate_service_endpoint_url("https://spaces.catbird.blue/", true).unwrap(),
            "https://spaces.catbird.blue"
        );

        // Non-loopback private, metadata, reserved, IPv4-mapped, port 0, and public HTTP remain blocked.
        for bad in [
            "http://example.com",
            "http://example.com:8080",
            "http://169.254.169.254",
            "http://10.0.0.1:8080",
            "http://172.16.0.1:8080",
            "http://192.168.1.1:8080",
            "http://100.64.0.1:8080",
            "http://[fc00::1]:8080",
            "http://[fe80::1]:8080",
            "http://[::ffff:127.0.0.1]:8080",
            "http://[::ffff:169.254.169.254]:8080",
            "http://sub.localhost:8080",
            "http://db.internal:8080",
            "http://127.0.0.1:0",
            "http://localhost:0",
            "http://user:pass@127.0.0.1:4100",
            "http://127.0.0.1:4100?x=1",
            "http://127.0.0.1:4100#frag",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://[::ffff:127.0.0.1]",
            "https://db.internal",
            "https://example.com:8443",
        ] {
            assert!(
                validate_service_endpoint_url(bad, true).is_err(),
                "{bad} must remain rejected even with allow_insecure_loopback=true"
            );
        }
    }
}
