//! `did:plc:` and `did:web:` URL validation and IP/host filtering for `atproto-spacesd`.

use petrel_core::Did;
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
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
        || octets[0] >= 240
}

fn is_non_global_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0])
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001)
        || v6.to_ipv4_mapped().is_some()
        || v6.to_ipv4().is_some()
}

fn is_explicit_loopback_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Ipv4(v4) => v4.is_loopback(),
        url::Host::Ipv6(v6) => v6.is_loopback(),
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
    }
}

/// Validate and normalize a Space service endpoint URL with optional explicit loopback opt-in.
pub fn validate_service_endpoint_url(
    raw: &str,
    allow_insecure_loopback: bool,
) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\\') || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("invalid endpoint URL: {raw}"));
    }
    let parsed = url::Url::parse(raw).map_err(|_| format!("invalid endpoint URL: {raw}"))?;
    if parsed.cannot_be_a_base() {
        return Err(format!("endpoint URL cannot be a base: {raw}"));
    }
    let authority_has_at = raw
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest).contains('@'))
        .unwrap_or(false);
    if authority_has_at || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("userinfo not allowed in endpoint URL: {raw}"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "query string and fragment not allowed in endpoint URL: {raw}"
        ));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && !(allow_insecure_loopback && scheme == "http") {
        return Err(format!("endpoint URL must use https://: {raw}"));
    }
    let Some(host) = parsed.host() else {
        return Err(format!("endpoint URL missing host: {raw}"));
    };
    let is_loopback = is_explicit_loopback_host(&host);
    if scheme == "http" {
        if !allow_insecure_loopback || !is_loopback {
            return Err(format!(
                "insecure http:// endpoint only allowed for explicit loopback hosts: {raw}"
            ));
        }
        if parsed.port_or_known_default().is_none_or(|p| p == 0) {
            return Err(format!("endpoint URL must use a non-zero port: {raw}"));
        }
    } else if allow_insecure_loopback && is_loopback {
        if parsed.port_or_known_default().is_none_or(|p| p == 0) {
            return Err(format!("endpoint URL must use a non-zero port: {raw}"));
        }
    } else {
        if parsed.port().is_some() {
            return Err(format!(
                "non-443 port not allowed in public endpoint URL: {raw}"
            ));
        }
        match host {
            url::Host::Ipv4(v4) => {
                if is_non_global_ip(IpAddr::V4(v4)) {
                    return Err(format!(
                        "non-global IPv4 address not allowed in endpoint URL: {raw}"
                    ));
                }
            }
            url::Host::Ipv6(v6) => {
                if is_non_global_ip(IpAddr::V6(v6)) {
                    return Err(format!(
                        "non-global IPv6 address not allowed in endpoint URL: {raw}"
                    ));
                }
            }
            url::Host::Domain(domain) => {
                let lower = domain.trim_end_matches('.').to_ascii_lowercase();
                let labels: Vec<&str> = lower.split('.').collect();
                if labels.len() < 2
                    || labels.iter().any(|l| l.is_empty())
                    || labels.first().copied() == Some("localhost")
                    || labels.last().is_some_and(|tld| RESERVED_TLDS.contains(tld))
                {
                    return Err(format!(
                        "loopback, private, single-label, or reserved host not allowed in endpoint URL: {raw}"
                    ));
                }
            }
        }
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Validate `did` (`did:plc:` or `did:web:`) and compute its DID document resolution URL.
pub fn did_resolution_url(
    did: &str,
    plc_directory_url: &str,
    allow_insecure_http_did_web: bool,
) -> Result<String, String> {
    if did.contains('?')
        || did.contains('#')
        || did.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || Did::parse(did).is_err()
    {
        return Err(format!("invalid DID: {did}"));
    }

    if let Some(plc_id) = did.strip_prefix("did:plc:") {
        if plc_id.len() != 24
            || !plc_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        {
            return Err(format!("invalid did:plc identifier: {did}"));
        }
        return Ok(format!(
            "{}/did:plc:{plc_id}",
            plc_directory_url.trim_end_matches('/')
        ));
    }

    let Some(web_specific) = did.strip_prefix("did:web:") else {
        return Err(format!("unsupported DID method: {did}"));
    };

    if web_specific.is_empty() {
        return Err("empty did:web authority".into());
    }
    if web_specific.contains(':') {
        return Err("subpath did:web identifiers are not supported in ATProto".into());
    }
    if web_specific.contains('@')
        || web_specific.contains('/')
        || web_specific.contains('\\')
        || web_specific.contains('?')
        || web_specific.contains('#')
    {
        return Err(format!("disallowed did:web host: {did}"));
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
        return Err(format!(
            "disallowed port or percent-encoding in did:web host: {did}"
        ));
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
        return Err(format!("disallowed did:web host: {did}"));
    }

    let host_lower = raw_host_decoded.to_ascii_lowercase();
    let labels: Vec<&str> = host_lower.split('.').collect();
    if labels.len() < 2 {
        return Err(format!("single-label did:web host rejected: {did}"));
    }
    if labels.last().is_some_and(|tld| RESERVED_TLDS.contains(tld))
        || labels.first().copied() == Some("localhost")
    {
        return Err(format!("local or reserved did:web host rejected: {did}"));
    }
    if labels
        .iter()
        .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("numeric did:web host rejected: {did}"));
    }
    if labels
        .last()
        .is_some_and(|tld| tld.as_bytes().first().is_some_and(u8::is_ascii_digit))
    {
        return Err(format!(
            "numeric-leading did:web top-level label rejected: {did}"
        ));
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
            return Err(format!("invalid DNS label in did:web host: {did}"));
        }
    }

    let candidate = format!("https://{host_lower}/.well-known/did.json");
    let parsed = url::Url::parse(&candidate).map_err(|_| format!("invalid did:web URL: {did}"))?;
    let host_is_unchanged_domain =
        matches!(parsed.host(), Some(url::Host::Domain(d)) if d == host_lower);
    if !host_is_unchanged_domain
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(format!(
            "disallowed did:web host after URL normalization: {did}"
        ));
    }

    Ok(candidate)
}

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
