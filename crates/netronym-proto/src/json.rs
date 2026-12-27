//! JSON serialization of records and messages in the HTTP API's shapes.
//!
//! Derived from:
//! - `DnsServerCore/WebServiceZonesApi.cs` (`WriteRecordAsJson` — camelCase `rData` layout used by
//!   `/api/zones/records/*`, `/api/cache/*`, `/api/allowed/*`, `/api/blocked/*`, and `www/js/zone.js`)
//! - `TechnitiumLibrary.Net/Dns/ResourceRecords/DnsResourceRecord.cs` and `Dns*RecordData.cs`
//!   (`SerializeTo` — PascalCase `RDATA` layout used by `/api/dnsClient/resolve`)
//! - `TechnitiumLibrary.Net/Dns/ZoneFile.cs` (`GetTtlString`)
//!
//! [`ResourceRecord`] also implements `serde::Serialize` and `serde::Deserialize` using a lossless
//! presentation-backed representation for native config/persistence.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::message::Message;
use crate::name::Name;
use crate::rdata::svcb::{
    KEY_ALPN, KEY_DOHPATH, KEY_ECH, KEY_IPV4HINT, KEY_IPV6HINT, KEY_MANDATORY, KEY_NO_DEFAULT_ALPN,
    KEY_OHTTP, KEY_PORT, SvcParamValue,
};
use crate::rdata::{ForwarderProxyType, Rdata};
use crate::record::ResourceRecord;
use crate::text::{encode_base32hex, encode_base64, encode_hex};
use crate::types::{Opcode, Rclass, Rcode, Rtype};

const MINUTE: u32 = 60;
const HOUR: u32 = 60 * MINUTE;
const DAY: u32 = 24 * HOUR;
const WEEK: u32 = 7 * DAY;

/// Formats a TTL in compact unit form (`1w2d`, `15m`, `0s`).
pub fn format_ttl_string(mut ttl: u32) -> String {
    let mut out = String::new();
    for (unit, suffix) in [(WEEK, 'w'), (DAY, 'd'), (HOUR, 'h'), (MINUTE, 'm')] {
        if ttl >= unit {
            let count = ttl / unit;
            ttl -= count * unit;
            out.push_str(&count.to_string());
            out.push(suffix);
        }
    }
    if ttl > 0 {
        out.push_str(&ttl.to_string());
        out.push('s');
    } else if out.is_empty() {
        out.push_str("0s");
    }
    out
}

/// DNSSEC validation status attached to records in API responses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DnssecStatus {
    #[default]
    Unknown,
    Disabled,
    Secure,
    Insecure,
    Bogus,
    Indeterminate,
}

impl DnssecStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DnssecStatus::Unknown => "Unknown",
            DnssecStatus::Disabled => "Disabled",
            DnssecStatus::Secure => "Secure",
            DnssecStatus::Insecure => "Insecure",
            DnssecStatus::Bogus => "Bogus",
            DnssecStatus::Indeterminate => "Indeterminate",
        }
    }
}

impl fmt::Display for DnssecStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata options controlling `WebServiceZonesApi.WriteRecordAsJson` output.
#[derive(Debug, Clone, Copy, Default)]
pub struct ZoneRecordOptions<'a> {
    /// `true` for authoritative zone endpoints (numeric `ttl` + `ttlString` + `disabled`);
    /// `false` for cache endpoints (`"ttl": "300 (5m)"`).
    pub authoritative: bool,
    pub disabled: bool,
    pub comments: Option<&'a str>,
    pub dnssec_status: DnssecStatus,
    pub stale: bool,
}

impl<'a> ZoneRecordOptions<'a> {
    pub fn authoritative() -> Self {
        ZoneRecordOptions {
            authoritative: true,
            ..ZoneRecordOptions::default()
        }
    }

    pub fn cache() -> Self {
        ZoneRecordOptions::default()
    }
}

fn domain_or_dot(name: &Name) -> String {
    if name.is_root() {
        ".".into()
    } else {
        name.to_api_string()
    }
}

fn insert_idn(map: &mut Map<String, Value>, key: &str, name: &Name) {
    if let Some(idn) = name.try_to_unicode() {
        map.insert(key.into(), Value::String(idn));
    }
}

fn colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn iso8601_utc(epoch_secs: u32) -> String {
    let secs = epoch_secs as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = crate::rdata::civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn dnssec_algorithm_name(alg: u8) -> String {
    match alg {
        0 => "Unknown".into(),
        1 => "RSAMD5".into(),
        3 => "DSA".into(),
        5 => "RSASHA1".into(),
        6 => "DSA_NSEC3_SHA1".into(),
        7 => "RSASHA1_NSEC3_SHA1".into(),
        8 => "RSASHA256".into(),
        10 => "RSASHA512".into(),
        12 => "ECC_GOST".into(),
        13 => "ECDSAP256SHA256".into(),
        14 => "ECDSAP384SHA384".into(),
        15 => "ED25519".into(),
        16 => "ED448".into(),
        253 => "PRIVATEDNS".into(),
        254 => "PRIVATEOID".into(),
        n => n.to_string(),
    }
}

fn dnssec_digest_type_name(dt: u8) -> String {
    match dt {
        0 => "Unknown".into(),
        1 => "SHA1".into(),
        2 => "SHA256".into(),
        3 => "GOST_R_34_11_94".into(),
        4 => "SHA384".into(),
        n => n.to_string(),
    }
}

/// Formats `DnsDnsKeyFlag` matching .NET `[Flags]` ascending-bit formatting
/// (e.g. `"SecureEntryPoint, ZoneKey"` for 257).
fn dnskey_flags_name(flags: u16) -> String {
    const KNOWN: u16 = 0x0001 | 0x0080 | 0x0100;
    if flags == 0 || (flags & !KNOWN) != 0 {
        return flags.to_string();
    }
    let mut parts = Vec::new();
    if flags & 0x0001 != 0 {
        parts.push("SecureEntryPoint");
    }
    if flags & 0x0080 != 0 {
        parts.push("Revoke");
    }
    if flags & 0x0100 != 0 {
        parts.push("ZoneKey");
    }
    parts.join(", ")
}

fn sshfp_algorithm_name(alg: u8) -> String {
    match alg {
        0 => "Reserved".into(),
        1 => "RSA".into(),
        2 => "DSA".into(),
        3 => "ECDSA".into(),
        4 => "Ed25519".into(),
        6 => "Ed448".into(),
        n => n.to_string(),
    }
}

fn sshfp_fp_type_name(fp: u8) -> String {
    match fp {
        0 => "Reserved".into(),
        1 => "SHA1".into(),
        2 => "SHA256".into(),
        n => n.to_string(),
    }
}

fn tlsa_usage_name(usage: u8) -> String {
    match usage {
        0 => "PKIX-TA".into(),
        1 => "PKIX-EE".into(),
        2 => "DANE-TA".into(),
        3 => "DANE-EE".into(),
        255 => "PrivCert".into(),
        n => n.to_string(),
    }
}

fn tlsa_selector_name(sel: u8) -> String {
    match sel {
        0 => "Cert".into(),
        1 => "SPKI".into(),
        255 => "PrivSel".into(),
        n => n.to_string(),
    }
}

fn tlsa_matching_name(m: u8) -> String {
    match m {
        0 => "Full".into(),
        1 => "SHA2-256".into(),
        2 => "SHA2-512".into(),
        255 => "PrivMatch".into(),
        n => n.to_string(),
    }
}

fn nsec3_hash_alg_name(alg: u8) -> String {
    match alg {
        0 => "Unknown".into(),
        1 => "SHA1".into(),
        n => n.to_string(),
    }
}

fn nsec3_flags_name(flags: u8) -> String {
    match flags {
        0 => "None".into(),
        1 => "OptOut".into(),
        n => n.to_string(),
    }
}

fn zonemd_scheme_name(scheme: u8) -> String {
    match scheme {
        0 => "Unknown".into(),
        1 => "Simple".into(),
        n => n.to_string(),
    }
}

fn zonemd_hash_alg_name(alg: u8) -> String {
    match alg {
        0 => "Unknown".into(),
        1 => "SHA384".into(),
        2 => "SHA512".into(),
        n => n.to_string(),
    }
}

fn svc_param_key_json(key: u16) -> String {
    match key {
        KEY_MANDATORY => "mandatory".into(),
        KEY_ALPN => "alpn".into(),
        KEY_NO_DEFAULT_ALPN => "no-default-alpn".into(),
        KEY_PORT => "port".into(),
        KEY_IPV4HINT => "ipv4hint".into(),
        KEY_ECH => "ech".into(),
        KEY_IPV6HINT => "ipv6hint".into(),
        KEY_DOHPATH => "dohpath".into(),
        KEY_OHTTP => "ohttp".into(),
        other => format!("key{other}"),
    }
}

fn svc_param_val_json(val: &SvcParamValue) -> String {
    match val {
        SvcParamValue::Mandatory(keys) => keys
            .iter()
            .map(|k| svc_param_key_json(*k))
            .collect::<Vec<_>>()
            .join(","),
        SvcParamValue::Alpn(ids) => ids
            .iter()
            .map(|id| String::from_utf8_lossy(id).into_owned())
            .collect::<Vec<_>>()
            .join(","),
        SvcParamValue::NoDefaultAlpn | SvcParamValue::Ohttp => String::new(),
        SvcParamValue::Port(p) => p.to_string(),
        SvcParamValue::Ipv4Hint(ips) => ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        SvcParamValue::Ipv6Hint(ips) => ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        SvcParamValue::Ech(b) => encode_base64(b),
        SvcParamValue::DohPath(b) | SvcParamValue::Unknown(b) => {
            String::from_utf8_lossy(b).into_owned()
        }
    }
}

fn opcode_client_name(op: Opcode) -> String {
    match op {
        Opcode::QUERY => "StandardQuery".into(),
        Opcode::IQUERY => "InverseQuery".into(),
        Opcode::STATUS => "ServerStatusRequest".into(),
        Opcode::NOTIFY => "Notify".into(),
        Opcode::UPDATE => "Update".into(),
        Opcode::DSO => "DnsStatefulOperations".into(),
        other => other.0.to_string(),
    }
}

fn rcode_client_name(rc: Rcode) -> String {
    match rc {
        Rcode::NOERROR => "NoError".into(),
        Rcode::FORMERR => "FormatError".into(),
        Rcode::SERVFAIL => "ServerFailure".into(),
        Rcode::NXDOMAIN => "NxDomain".into(),
        Rcode::NOTIMP => "NotImplemented".into(),
        Rcode::REFUSED => "Refused".into(),
        Rcode::YXDOMAIN => "YXDomain".into(),
        Rcode::YXRRSET => "YXRRSet".into(),
        Rcode::NXRRSET => "NXRRSet".into(),
        Rcode::NOTAUTH => "NotAuth".into(),
        Rcode::NOTZONE => "NotZone".into(),
        other => other.to_string(),
    }
}

impl Rdata {
    /// Serializes this RDATA into the camelCase `"rData"` object produced by
    /// `WebServiceZonesApi.WriteRecordAsJson` and consumed by `www/js/zone.js`.
    pub fn to_zone_json(&self, authoritative: bool) -> Value {
        let mut m = Map::new();
        match self {
            Rdata::A(ip) => {
                m.insert("ipAddress".into(), json!(ip.to_string()));
            }
            Rdata::Aaaa(ip) => {
                m.insert("ipAddress".into(), json!(ip.to_string()));
            }
            Rdata::Ns(ns) => {
                m.insert("nameServer".into(), json!(domain_or_dot(ns)));
                insert_idn(&mut m, "nameServerIdn", ns);
            }
            Rdata::Cname(cname) => {
                m.insert("cname".into(), json!(domain_or_dot(cname)));
                insert_idn(&mut m, "cnameIdn", cname);
            }
            Rdata::Dname(dname) => {
                m.insert("dname".into(), json!(domain_or_dot(dname)));
                insert_idn(&mut m, "dnameIdn", dname);
            }
            Rdata::Ptr(ptr) => {
                m.insert("ptrName".into(), json!(domain_or_dot(ptr)));
                insert_idn(&mut m, "ptrNameIdn", ptr);
            }
            Rdata::Aname(aname) => {
                m.insert("aname".into(), json!(domain_or_dot(aname)));
                insert_idn(&mut m, "anameIdn", aname);
            }
            Rdata::Soa(soa) => {
                m.insert("primaryNameServer".into(), json!(soa.mname.to_api_string()));
                insert_idn(&mut m, "primaryNameServerIdn", &soa.mname);
                m.insert("responsiblePerson".into(), json!(soa.rname.to_api_string()));
                m.insert("serial".into(), json!(soa.serial));
                if authoritative {
                    m.insert("refresh".into(), json!(soa.refresh));
                    m.insert("retry".into(), json!(soa.retry));
                    m.insert("expire".into(), json!(soa.expire));
                    m.insert("minimum".into(), json!(soa.minimum));
                    m.insert(
                        "refreshString".into(),
                        json!(format_ttl_string(soa.refresh)),
                    );
                    m.insert("retryString".into(), json!(format_ttl_string(soa.retry)));
                    m.insert("expireString".into(), json!(format_ttl_string(soa.expire)));
                    m.insert(
                        "minimumString".into(),
                        json!(format_ttl_string(soa.minimum)),
                    );
                } else {
                    for (k, v) in [
                        ("refresh", soa.refresh),
                        ("retry", soa.retry),
                        ("expire", soa.expire),
                        ("minimum", soa.minimum),
                    ] {
                        m.insert(k.into(), json!(format!("{v} ({})", format_ttl_string(v))));
                    }
                }
            }
            Rdata::Mx(mx) => {
                m.insert("preference".into(), json!(mx.preference));
                m.insert("exchange".into(), json!(domain_or_dot(&mx.exchange)));
                insert_idn(&mut m, "exchangeIdn", &mx.exchange);
            }
            Rdata::Txt(txt) | Rdata::Spf(txt) => {
                let split_text = txt.strings.len() > 1
                    && txt.strings[..txt.strings.len() - 1]
                        .iter()
                        .any(|s| s.len() != 255);
                let strings: Vec<String> = txt
                    .strings
                    .iter()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect();
                let b64: Vec<String> = txt.strings.iter().map(|s| encode_base64(s)).collect();
                m.insert("text".into(), json!(txt.text()));
                m.insert("splitText".into(), json!(split_text));
                m.insert("characterStrings".into(), json!(strings));
                m.insert("characterStringsBase64".into(), json!(b64));
            }
            Rdata::Hinfo(h) => {
                m.insert(
                    "cpu".into(),
                    json!(String::from_utf8_lossy(&h.cpu).into_owned()),
                );
                m.insert(
                    "os".into(),
                    json!(String::from_utf8_lossy(&h.os).into_owned()),
                );
            }
            Rdata::Rp(rp) => {
                m.insert("mailbox".into(), json!(rp.mbox.to_api_string()));
                m.insert("txtDomain".into(), json!(rp.txt.to_api_string()));
                insert_idn(&mut m, "txtDomainIdn", &rp.txt);
            }
            Rdata::Afsdb(a) => {
                m.insert("subtype".into(), json!(a.subtype));
                m.insert("hostname".into(), json!(domain_or_dot(&a.hostname)));
                insert_idn(&mut m, "hostnameIdn", &a.hostname);
            }
            Rdata::Srv(srv) => {
                m.insert("priority".into(), json!(srv.priority));
                m.insert("weight".into(), json!(srv.weight));
                m.insert("port".into(), json!(srv.port));
                m.insert("target".into(), json!(domain_or_dot(&srv.target)));
                insert_idn(&mut m, "targetIdn", &srv.target);
            }
            Rdata::Naptr(n) => {
                m.insert("order".into(), json!(n.order));
                m.insert("preference".into(), json!(n.preference));
                m.insert(
                    "flags".into(),
                    json!(String::from_utf8_lossy(&n.flags).into_owned()),
                );
                m.insert(
                    "services".into(),
                    json!(String::from_utf8_lossy(&n.services).into_owned()),
                );
                m.insert(
                    "regexp".into(),
                    json!(String::from_utf8_lossy(&n.regexp).into_owned()),
                );
                m.insert("replacement".into(), json!(domain_or_dot(&n.replacement)));
                insert_idn(&mut m, "replacementIdn", &n.replacement);
            }
            Rdata::Caa(caa) => {
                m.insert("flags".into(), json!(caa.flags));
                m.insert(
                    "tag".into(),
                    json!(String::from_utf8_lossy(&caa.tag).into_owned()),
                );
                m.insert(
                    "value".into(),
                    json!(String::from_utf8_lossy(&caa.value).into_owned()),
                );
            }
            Rdata::Uri(uri) => {
                m.insert("priority".into(), json!(uri.priority));
                m.insert("weight".into(), json!(uri.weight));
                m.insert(
                    "uri".into(),
                    json!(String::from_utf8_lossy(&uri.target).into_owned()),
                );
            }
            Rdata::Sshfp(s) => {
                m.insert("algorithm".into(), json!(sshfp_algorithm_name(s.algorithm)));
                m.insert(
                    "fingerprintType".into(),
                    json!(sshfp_fp_type_name(s.fp_type)),
                );
                m.insert("fingerprint".into(), json!(encode_hex(&s.fingerprint)));
            }
            Rdata::Tlsa(t) | Rdata::Smimea(t) => {
                m.insert("certificateUsage".into(), json!(tlsa_usage_name(t.usage)));
                m.insert("selector".into(), json!(tlsa_selector_name(t.selector)));
                m.insert(
                    "matchingType".into(),
                    json!(tlsa_matching_name(t.matching_type)),
                );
                m.insert(
                    "certificateAssociationData".into(),
                    json!(encode_hex(&t.data)),
                );
            }
            Rdata::Apl(apl) => {
                let prefixes: Vec<Value> = apl
                    .items
                    .iter()
                    .map(|item| {
                        let (family, addr) = match item.family {
                            1 => {
                                let mut o = [0u8; 4];
                                let l = item.afd.len().min(4);
                                o[..l].copy_from_slice(&item.afd[..l]);
                                ("IPv4".to_string(), std::net::Ipv4Addr::from(o).to_string())
                            }
                            2 => {
                                let mut o = [0u8; 16];
                                let l = item.afd.len().min(16);
                                o[..l].copy_from_slice(&item.afd[..l]);
                                ("IPv6".to_string(), std::net::Ipv6Addr::from(o).to_string())
                            }
                            other => (other.to_string(), encode_hex(&item.afd)),
                        };
                        json!({
                            "addressFamily": family,
                            "prefix": item.prefix,
                            "negation": item.negation,
                            "afdPart": addr,
                        })
                    })
                    .collect();
                m.insert("addressPrefixes".into(), Value::Array(prefixes));
            }
            Rdata::Ds(ds) | Rdata::Cds(ds) => {
                m.insert("keyTag".into(), json!(ds.key_tag));
                m.insert(
                    "algorithm".into(),
                    json!(dnssec_algorithm_name(ds.algorithm)),
                );
                m.insert("algorithmNumber".into(), json!(ds.algorithm));
                m.insert(
                    "digestType".into(),
                    json!(dnssec_digest_type_name(ds.digest_type)),
                );
                m.insert("digestTypeNumber".into(), json!(ds.digest_type));
                m.insert("digest".into(), json!(encode_hex(&ds.digest)));
            }
            Rdata::Dnskey(k) | Rdata::Cdnskey(k) => {
                m.insert("flags".into(), json!(dnskey_flags_name(k.flags)));
                m.insert("protocol".into(), json!(k.protocol));
                m.insert(
                    "algorithm".into(),
                    json!(dnssec_algorithm_name(k.algorithm)),
                );
                m.insert("algorithmNumber".into(), json!(k.algorithm));
                m.insert("publicKey".into(), json!(encode_base64(&k.public_key)));
                m.insert("computedKeyTag".into(), json!(k.key_tag()));
            }
            Rdata::Rrsig(sig) => {
                m.insert("typeCovered".into(), json!(sig.type_covered.to_string()));
                m.insert(
                    "algorithm".into(),
                    json!(dnssec_algorithm_name(sig.algorithm)),
                );
                m.insert("algorithmNumber".into(), json!(sig.algorithm));
                m.insert("labels".into(), json!(sig.labels));
                m.insert("originalTtl".into(), json!(sig.original_ttl));
                m.insert(
                    "signatureExpiration".into(),
                    json!(iso8601_utc(sig.expiration)),
                );
                m.insert(
                    "signatureInception".into(),
                    json!(iso8601_utc(sig.inception)),
                );
                m.insert("keyTag".into(), json!(sig.key_tag));
                m.insert("signersName".into(), json!(domain_or_dot(&sig.signer_name)));
                m.insert("signature".into(), json!(encode_base64(&sig.signature)));
            }
            Rdata::Nsec(nsec) => {
                m.insert(
                    "nextDomainName".into(),
                    json!(nsec.next_domain.to_api_string()),
                );
                let types: Vec<String> =
                    nsec.types.types().iter().map(ToString::to_string).collect();
                m.insert("types".into(), json!(types));
            }
            Rdata::Nsec3(n3) => {
                m.insert(
                    "hashAlgorithm".into(),
                    json!(nsec3_hash_alg_name(n3.hash_algorithm)),
                );
                m.insert("flags".into(), json!(nsec3_flags_name(n3.flags)));
                m.insert("iterations".into(), json!(n3.iterations));
                m.insert("salt".into(), json!(encode_hex(&n3.salt)));
                m.insert(
                    "nextHashedOwnerName".into(),
                    json!(encode_base32hex(&n3.next_hashed_owner)),
                );
                let types: Vec<String> = n3.types.types().iter().map(ToString::to_string).collect();
                m.insert("types".into(), json!(types));
            }
            Rdata::Nsec3Param(n3p) => {
                m.insert(
                    "hashAlgorithm".into(),
                    json!(nsec3_hash_alg_name(n3p.hash_algorithm)),
                );
                m.insert("flags".into(), json!(nsec3_flags_name(n3p.flags)));
                m.insert("iterations".into(), json!(n3p.iterations));
                m.insert("salt".into(), json!(encode_hex(&n3p.salt)));
            }
            Rdata::Zonemd(z) => {
                m.insert("serial".into(), json!(z.serial));
                m.insert("scheme".into(), json!(zonemd_scheme_name(z.scheme)));
                m.insert(
                    "hashAlgorithm".into(),
                    json!(zonemd_hash_alg_name(z.hash_algorithm)),
                );
                m.insert("digest".into(), json!(encode_hex(&z.digest)));
            }
            Rdata::Svcb(svcb) | Rdata::Https(svcb) => {
                m.insert("svcPriority".into(), json!(svcb.priority));
                m.insert("svcTargetName".into(), json!(svcb.target.to_api_string()));
                let mut params = Map::new();
                for (k, v) in &svcb.params {
                    params.insert(svc_param_key_json(*k), Value::String(svc_param_val_json(v)));
                }
                m.insert("svcParams".into(), Value::Object(params));
            }
            Rdata::Tsig(tsig) => {
                m.insert(
                    "algorithmName".into(),
                    json!(tsig.algorithm.to_api_string()),
                );
                m.insert("timeSigned".into(), json!(tsig.time_signed));
                m.insert("fudge".into(), json!(tsig.fudge));
                m.insert("mac".into(), json!(encode_base64(&tsig.mac)));
                m.insert("originalId".into(), json!(tsig.original_id));
                m.insert("error".into(), json!(tsig.error.to_string()));
                m.insert("other".into(), json!(encode_base64(&tsig.other)));
            }
            Rdata::Opt(opts) => {
                let list: Vec<String> = opts.iter().map(ToString::to_string).collect();
                m.insert("options".into(), json!(list));
            }
            Rdata::Fwd(fwd) => {
                m.insert("protocol".into(), json!(fwd.protocol.to_string()));
                m.insert("forwarder".into(), json!(fwd.forwarder));
                m.insert("priority".into(), json!(fwd.priority));
                m.insert("dnssecValidation".into(), json!(fwd.dnssec_validation));
                m.insert("proxyType".into(), json!(fwd.proxy_type.to_string()));
                if (fwd.proxy_type == ForwarderProxyType::HTTP
                    || fwd.proxy_type == ForwarderProxyType::SOCKS5)
                    && let Some(p) = &fwd.proxy
                {
                    m.insert("proxyAddress".into(), json!(p.address));
                    m.insert("proxyPort".into(), json!(p.port));
                    m.insert("proxyUsername".into(), json!(p.username));
                    m.insert("proxyPassword".into(), json!(p.password));
                }
            }
            Rdata::App(app) => {
                m.insert("appName".into(), json!(app.app_name));
                m.insert("classPath".into(), json!(app.class_path));
                m.insert("data".into(), json!(app.data));
            }
            Rdata::Alias(alias) => {
                m.insert("type".into(), json!(alias.target_type.to_string()));
                m.insert("alias".into(), json!(domain_or_dot(&alias.target)));
                insert_idn(&mut m, "aliasIdn", &alias.target);
            }
            Rdata::Unknown(bytes) => {
                m.insert("value".into(), json!(colon_hex(bytes)));
            }
        }
        Value::Object(m)
    }

    /// Serializes this RDATA into the PascalCase `"RDATA"` object used by
    /// `DnsResourceRecord.SerializeTo` (`/api/dnsClient/resolve`).
    pub fn to_client_json(&self) -> Value {
        let mut m = Map::new();
        match self {
            Rdata::A(ip) => {
                m.insert("IPAddress".into(), json!(ip.to_string()));
            }
            Rdata::Aaaa(ip) => {
                m.insert("IPAddress".into(), json!(ip.to_string()));
            }
            Rdata::Ns(ns) => {
                m.insert("NameServer".into(), json!(ns.to_api_string()));
                insert_idn(&mut m, "NameServerIDN", ns);
            }
            Rdata::Cname(d) | Rdata::Dname(d) | Rdata::Ptr(d) | Rdata::Aname(d) => {
                m.insert("Domain".into(), json!(d.to_api_string()));
                insert_idn(&mut m, "DomainIDN", d);
            }
            Rdata::Soa(soa) => {
                m.insert("PrimaryNameServer".into(), json!(soa.mname.to_api_string()));
                insert_idn(&mut m, "PrimaryNameServerIDN", &soa.mname);
                m.insert("ResponsiblePerson".into(), json!(soa.rname.to_api_string()));
                m.insert("Serial".into(), json!(soa.serial));
                m.insert("Refresh".into(), json!(soa.refresh));
                m.insert("Retry".into(), json!(soa.retry));
                m.insert("Expire".into(), json!(soa.expire));
                m.insert("Minimum".into(), json!(soa.minimum));
            }
            Rdata::Mx(mx) => {
                m.insert("Preference".into(), json!(mx.preference));
                m.insert("Exchange".into(), json!(mx.exchange.to_api_string()));
                insert_idn(&mut m, "ExchangeIDN", &mx.exchange);
            }
            Rdata::Txt(txt) | Rdata::Spf(txt) => {
                m.insert("Text".into(), json!(txt.text()));
            }
            Rdata::Hinfo(h) => {
                m.insert(
                    "CPU".into(),
                    json!(String::from_utf8_lossy(&h.cpu).into_owned()),
                );
                m.insert(
                    "OS".into(),
                    json!(String::from_utf8_lossy(&h.os).into_owned()),
                );
            }
            Rdata::Svcb(svcb) | Rdata::Https(svcb) => {
                m.insert("SvcPriority".into(), json!(svcb.priority));
                m.insert("TargetName".into(), json!(svcb.target.to_api_string()));
                let mut params = Map::new();
                for (k, v) in &svcb.params {
                    params.insert(svc_param_key_json(*k), Value::String(svc_param_val_json(v)));
                }
                m.insert("SvcParams".into(), Value::Object(params));
            }
            other => {
                // Remaining types mirror the zone representation or fall back to hex/text.
                return other.to_zone_json(true);
            }
        }
        Value::Object(m)
    }
}

impl ResourceRecord {
    /// Serializes this record into the Zone/Cache API JSON object.
    pub fn to_zone_json(&self, opts: ZoneRecordOptions<'_>) -> Value {
        let mut m = Map::new();
        m.insert("name".into(), json!(self.name.to_api_string()));
        insert_idn(&mut m, "nameIdn", &self.name);
        m.insert("type".into(), json!(self.rtype.to_string()));
        if opts.authoritative {
            m.insert("ttl".into(), json!(self.ttl));
            m.insert("ttlString".into(), json!(format_ttl_string(self.ttl)));
            m.insert("disabled".into(), json!(opts.disabled));
            if let Some(comments) = opts.comments
                && !comments.is_empty()
            {
                m.insert("comments".into(), json!(comments));
            }
        } else if opts.stale {
            m.insert("ttl".into(), json!("0 (0s)"));
        } else {
            m.insert(
                "ttl".into(),
                json!(format!("{} ({})", self.ttl, format_ttl_string(self.ttl))),
            );
        }
        m.insert("rData".into(), self.rdata.to_zone_json(opts.authoritative));
        m.insert("dnssecStatus".into(), json!(opts.dnssec_status.as_str()));
        Value::Object(m)
    }

    /// Serializes this record into the PascalCase JSON object used by `/api/dnsClient/resolve`.
    pub fn to_client_json(&self, dnssec_status: DnssecStatus) -> Value {
        let rdlen = self.rdata.to_wire().map_or(0, |b| b.len());
        let mut m = Map::new();
        m.insert("Name".into(), json!(self.name.to_api_string()));
        insert_idn(&mut m, "NameIDN", &self.name);
        m.insert("Type".into(), json!(self.rtype.to_string()));
        m.insert("Class".into(), json!(self.class.to_string()));
        m.insert(
            "TTL".into(),
            json!(format!("{} ({})", self.ttl, format_ttl_string(self.ttl))),
        );
        m.insert("RDLENGTH".into(), json!(format!("{rdlen} bytes")));
        m.insert("RDATA".into(), self.rdata.to_client_json());
        m.insert("DnssecStatus".into(), json!(dnssec_status.as_str()));
        Value::Object(m)
    }
}

impl Message {
    /// Serializes this message into the JSON shape of `/api/dnsClient/resolve`.
    pub fn to_client_json(&self) -> Value {
        let questions: Vec<Value> = self
            .questions
            .iter()
            .map(|q| {
                let mut m = Map::new();
                m.insert("Name".into(), json!(q.name.to_api_string()));
                insert_idn(&mut m, "NameIDN", &q.name);
                m.insert("Type".into(), json!(q.qtype.to_string()));
                m.insert("Class".into(), json!(q.qclass.to_string()));
                Value::Object(m)
            })
            .collect();
        let rr_vec = |recs: &[ResourceRecord]| -> Vec<Value> {
            recs.iter()
                .map(|r| r.to_client_json(DnssecStatus::Unknown))
                .collect()
        };
        let arcount = self.additional.len() + usize::from(self.edns.is_some());
        json!({
            "Identifier": self.header.id,
            "IsResponse": self.header.qr,
            "OPCODE": opcode_client_name(self.header.opcode),
            "AuthoritativeAnswer": self.header.aa,
            "Truncation": self.header.tc,
            "RecursionDesired": self.header.rd,
            "RecursionAvailable": self.header.ra,
            "Z": u8::from(self.header.z),
            "AuthenticData": self.header.ad,
            "CheckingDisabled": self.header.cd,
            "RCODE": rcode_client_name(self.rcode),
            "QDCOUNT": self.questions.len(),
            "ANCOUNT": self.answers.len(),
            "NSCOUNT": self.authority.len(),
            "ARCOUNT": arcount,
            "Question": questions,
            "Answer": rr_vec(&self.answers),
            "Authority": rr_vec(&self.authority),
            "Additional": rr_vec(&self.additional),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct SerdeRecord {
    name: Name,
    #[serde(rename = "type")]
    rtype: Rtype,
    #[serde(default = "default_in_class")]
    class: Rclass,
    ttl: u32,
    rdata: String,
}

fn default_in_class() -> Rclass {
    Rclass::IN
}

impl Serialize for ResourceRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SerdeRecord {
            name: self.name.clone(),
            rtype: self.rtype,
            class: self.class,
            ttl: self.ttl,
            rdata: self.rdata.to_string(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ResourceRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = SerdeRecord::deserialize(deserializer)?;
        let toks = crate::text::tokenize(&raw.rdata).map_err(serde::de::Error::custom)?;
        let rdata =
            Rdata::parse(raw.rtype, &toks, &Name::root()).map_err(serde::de::Error::custom)?;
        Ok(ResourceRecord::with_type(
            raw.name, raw.rtype, raw.class, raw.ttl, rdata,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdata::parse_ttl;

    #[test]
    fn ttl_strings() {
        assert_eq!(format_ttl_string(0), "0s");
        assert_eq!(format_ttl_string(45), "45s");
        assert_eq!(format_ttl_string(300), "5m");
        assert_eq!(format_ttl_string(3600), "1h");
        assert_eq!(format_ttl_string(5400), "1h30m");
        assert_eq!(format_ttl_string(86400), "1d");
        assert_eq!(format_ttl_string(604800), "1w");
        assert_eq!(format_ttl_string(604800 + 86400 + 61), "1w1d1m1s");
        for v in [0, 1, 60, 300, 3600, 5400, 86400, 604800, 789123] {
            assert_eq!(parse_ttl(&format_ttl_string(v)).unwrap(), v);
        }
    }

    #[test]
    fn zone_api_shapes_match_apidocs() {
        let origin = Name::parse("example.com.").unwrap();

        let a = ResourceRecord::parse("@ 3600 IN A 1.1.1.1", &origin, 3600).unwrap();
        let j = a.to_zone_json(ZoneRecordOptions::authoritative());
        assert_eq!(j["name"], "example.com");
        assert_eq!(j["type"], "A");
        assert_eq!(j["ttl"], 3600);
        assert_eq!(j["ttlString"], "1h");
        assert_eq!(j["disabled"], false);
        assert_eq!(j["rData"]["ipAddress"], "1.1.1.1");
        assert_eq!(j["dnssecStatus"], "Unknown");

        // Cache mode uses combined TTL string.
        let cj = a.to_zone_json(ZoneRecordOptions::cache());
        assert_eq!(cj["ttl"], "3600 (1h)");

        // DNSKEY flags order & key tag per APIDOCS.md:3447.
        let dnskey = ResourceRecord::parse(
            "@ 86400 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
            &origin,
            3600,
        )
        .unwrap();
        let kj = dnskey.to_zone_json(ZoneRecordOptions::authoritative());
        assert_eq!(kj["rData"]["flags"], "SecureEntryPoint, ZoneKey");
        assert_eq!(kj["rData"]["algorithm"], "ECDSAP256SHA256");
        assert_eq!(kj["rData"]["algorithmNumber"], 13);

        // RRSIG ISO-8601 timestamps per APIDOCS.md:3344.
        let rrsig = ResourceRecord::parse(
            "@ 900 IN RRSIG A 13 2 900 20220315114531 20220305104531 61009 example.com. dGVzdA==",
            &origin,
            3600,
        )
        .unwrap();
        let sj = rrsig.to_zone_json(ZoneRecordOptions::authoritative());
        assert_eq!(sj["rData"]["signatureExpiration"], "2022-03-15T11:45:31Z");
        assert_eq!(sj["rData"]["signatureInception"], "2022-03-05T10:45:31Z");

        // TXT characterStrings + characterStringsBase64 + splitText.
        let txt = ResourceRecord::parse(r#"@ 300 IN TXT "part1" "part2""#, &origin, 300).unwrap();
        let tj = txt.to_zone_json(ZoneRecordOptions::authoritative());
        assert_eq!(tj["rData"]["text"], "part1part2");
        assert_eq!(tj["rData"]["splitText"], true);
        assert_eq!(tj["rData"]["characterStrings"], json!(["part1", "part2"]));

        // SVCB svcParams object.
        let svcb = ResourceRecord::parse(
            r#"@ 300 IN HTTPS 1 . alpn="h2,h3" no-default-alpn port=8443"#,
            &origin,
            300,
        )
        .unwrap();
        let svj = svcb.to_zone_json(ZoneRecordOptions::authoritative());
        assert_eq!(svj["rData"]["svcPriority"], 1);
        assert_eq!(svj["rData"]["svcTargetName"], "");
        assert_eq!(svj["rData"]["svcParams"]["alpn"], "h2,h3");
        assert_eq!(svj["rData"]["svcParams"]["no-default-alpn"], "");
        assert_eq!(svj["rData"]["svcParams"]["port"], "8443");

        // IDN fields emitted only when punycode is present.
        let idn_ns =
            ResourceRecord::parse("@ 300 IN NS ns1.xn--bcher-kva.example.", &origin, 300).unwrap();
        let ij = idn_ns.to_zone_json(ZoneRecordOptions::authoritative());
        assert_eq!(ij["rData"]["nameServerIdn"], "ns1.bücher.example");
    }

    #[test]
    fn client_json_and_serde_round_trip() {
        use crate::record::Question;

        let origin = Name::parse("example.com.").unwrap();
        let a = ResourceRecord::parse("@ 86400 IN A 127.0.0.1", &origin, 3600).unwrap();

        // Lossless serde round-trip.
        let encoded = serde_json::to_string(&a).unwrap();
        let decoded: ResourceRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, a);

        // DnsClient PascalCase shape per APIDOCS.md:5000.
        let q = Message::query(1, Question::new(origin, Rtype::A));
        let mut resp = Message::response_to(&q);
        resp.header.aa = true;
        resp.header.ra = true;
        resp.answers.push(a);
        let mj = resp.to_client_json();
        assert_eq!(mj["OPCODE"], "StandardQuery");
        assert_eq!(mj["RCODE"], "NoError");
        assert_eq!(mj["Answer"][0]["RDLENGTH"], "4 bytes");
        assert_eq!(mj["Answer"][0]["RDATA"]["IPAddress"], "127.0.0.1");
    }
}
