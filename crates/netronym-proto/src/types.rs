//! RR type, class, opcode and response code.
//!
//! Derived from the enums in TechnitiumLibrary `Dns/ResourceRecords/DnsResourceRecord.cs`
//! (`DnsResourceRecordType`, `DnsClass`) and `Dns/DnsDatagram.cs` (`DnsOpcode`, `DnsResponseCode`).
//! All four are newtypes so that unassigned values round-trip.

use std::fmt;
use std::str::FromStr;

macro_rules! code_type {
    (
        $(#[$meta:meta])*
        $name:ident($repr:ty), prefix = $prefix:literal, {
            $($konst:ident = $val:literal => $mn:literal),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub $repr);

        impl $name {
            $(pub const $konst: $name = $name($val);)*

            /// Mnemonic, if this value has one.
            pub fn mnemonic(self) -> Option<&'static str> {
                match self.0 {
                    $($val => Some($mn),)*
                    _ => None,
                }
            }

            /// Looks up a mnemonic (case-insensitive) or the generic form (e.g. `TYPE65534`).
            pub fn from_mnemonic(s: &str) -> Option<Self> {
                $(if s.eq_ignore_ascii_case($mn) { return Some($name($val)); })*
                let digits = s.get(..$prefix.len())
                    .filter(|p| p.eq_ignore_ascii_case($prefix))
                    .and_then(|_| s.get($prefix.len()..))?;
                digits.parse::<$repr>().ok().map($name)
            }
        }

        impl From<$repr> for $name {
            fn from(v: $repr) -> Self {
                $name(v)
            }
        }

        impl From<$name> for $repr {
            fn from(v: $name) -> Self {
                v.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.mnemonic() {
                    Some(m) => f.write_str(m),
                    None => write!(f, concat!($prefix, "{}"), self.0),
                }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl FromStr for $name {
            type Err = UnknownMnemonic;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::from_mnemonic(s).ok_or(UnknownMnemonic)
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                s.parse::<$name>()
                    .or_else(|_| s.parse::<$repr>().map($name))
                    .map_err(|_| serde::de::Error::custom("unknown mnemonic"))
            }
        }
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("unknown mnemonic")]
pub struct UnknownMnemonic;

code_type! {
    /// Resource record type (RFC 1035 section 3.2.2 and the IANA registry).
    Rtype(u16), prefix = "TYPE", {
        A = 1 => "A",
        NS = 2 => "NS",
        MD = 3 => "MD",
        MF = 4 => "MF",
        CNAME = 5 => "CNAME",
        SOA = 6 => "SOA",
        MB = 7 => "MB",
        MG = 8 => "MG",
        MR = 9 => "MR",
        NULL = 10 => "NULL",
        WKS = 11 => "WKS",
        PTR = 12 => "PTR",
        HINFO = 13 => "HINFO",
        MINFO = 14 => "MINFO",
        MX = 15 => "MX",
        TXT = 16 => "TXT",
        RP = 17 => "RP",
        AFSDB = 18 => "AFSDB",
        X25 = 19 => "X25",
        ISDN = 20 => "ISDN",
        RT = 21 => "RT",
        NSAP = 22 => "NSAP",
        NSAP_PTR = 23 => "NSAP-PTR",
        SIG = 24 => "SIG",
        KEY = 25 => "KEY",
        PX = 26 => "PX",
        GPOS = 27 => "GPOS",
        AAAA = 28 => "AAAA",
        LOC = 29 => "LOC",
        NXT = 30 => "NXT",
        EID = 31 => "EID",
        NIMLOC = 32 => "NIMLOC",
        SRV = 33 => "SRV",
        ATMA = 34 => "ATMA",
        NAPTR = 35 => "NAPTR",
        KX = 36 => "KX",
        CERT = 37 => "CERT",
        A6 = 38 => "A6",
        DNAME = 39 => "DNAME",
        SINK = 40 => "SINK",
        OPT = 41 => "OPT",
        APL = 42 => "APL",
        DS = 43 => "DS",
        SSHFP = 44 => "SSHFP",
        IPSECKEY = 45 => "IPSECKEY",
        RRSIG = 46 => "RRSIG",
        NSEC = 47 => "NSEC",
        DNSKEY = 48 => "DNSKEY",
        DHCID = 49 => "DHCID",
        NSEC3 = 50 => "NSEC3",
        NSEC3PARAM = 51 => "NSEC3PARAM",
        TLSA = 52 => "TLSA",
        SMIMEA = 53 => "SMIMEA",
        HIP = 55 => "HIP",
        NINFO = 56 => "NINFO",
        RKEY = 57 => "RKEY",
        TALINK = 58 => "TALINK",
        CDS = 59 => "CDS",
        CDNSKEY = 60 => "CDNSKEY",
        OPENPGPKEY = 61 => "OPENPGPKEY",
        CSYNC = 62 => "CSYNC",
        ZONEMD = 63 => "ZONEMD",
        SVCB = 64 => "SVCB",
        HTTPS = 65 => "HTTPS",
        SPF = 99 => "SPF",
        UINFO = 100 => "UINFO",
        UID = 101 => "UID",
        GID = 102 => "GID",
        UNSPEC = 103 => "UNSPEC",
        NID = 104 => "NID",
        L32 = 105 => "L32",
        L64 = 106 => "L64",
        LP = 107 => "LP",
        EUI48 = 108 => "EUI48",
        EUI64 = 109 => "EUI64",
        NXNAME = 128 => "NXNAME",
        TKEY = 249 => "TKEY",
        TSIG = 250 => "TSIG",
        IXFR = 251 => "IXFR",
        AXFR = 252 => "AXFR",
        MAILB = 253 => "MAILB",
        MAILA = 254 => "MAILA",
        ANY = 255 => "ANY",
        URI = 256 => "URI",
        CAA = 257 => "CAA",
        AVC = 258 => "AVC",
        DOA = 259 => "DOA",
        AMTRELAY = 260 => "AMTRELAY",
        RESINFO = 261 => "RESINFO",
        WALLET = 262 => "WALLET",
        CLA = 263 => "CLA",
        IPN = 264 => "IPN",
        TA = 32768 => "TA",
        DLV = 32769 => "DLV",
        // Technitium private-use types.
        ANAME = 65280 => "ANAME",
        FWD = 65281 => "FWD",
        APP = 65282 => "APP",
        CHILD_NS = 65283 => "CHILD_NS",
        PARENT_NS = 65284 => "PARENT_NS",
        ALIAS = 65357 => "ALIAS",
    }
}

impl Rtype {
    /// Meta/query types (RFC 6895 section 3.1) that never appear as stored data.
    pub fn is_meta(self) -> bool {
        matches!(self.0, 128..=255) && self != Rtype::NXNAME || self == Rtype::OPT
    }
}

code_type! {
    /// DNS class (RFC 1035 section 3.2.4).
    Rclass(u16), prefix = "CLASS", {
        IN = 1 => "IN",
        CS = 2 => "CS",
        CH = 3 => "CH",
        HS = 4 => "HS",
        NONE = 254 => "NONE",
        ANY = 255 => "ANY",
    }
}

code_type! {
    /// Header opcode (4 bits).
    Opcode(u8), prefix = "OPCODE", {
        QUERY = 0 => "QUERY",
        IQUERY = 1 => "IQUERY",
        STATUS = 2 => "STATUS",
        NOTIFY = 4 => "NOTIFY",
        UPDATE = 5 => "UPDATE",
        DSO = 6 => "DSO",
    }
}

code_type! {
    /// Response code, including the extended range carried in OPT/TSIG (12 bits in messages).
    Rcode(u16), prefix = "RCODE", {
        NOERROR = 0 => "NOERROR",
        FORMERR = 1 => "FORMERR",
        SERVFAIL = 2 => "SERVFAIL",
        NXDOMAIN = 3 => "NXDOMAIN",
        NOTIMP = 4 => "NOTIMP",
        REFUSED = 5 => "REFUSED",
        YXDOMAIN = 6 => "YXDOMAIN",
        YXRRSET = 7 => "YXRRSET",
        NXRRSET = 8 => "NXRRSET",
        NOTAUTH = 9 => "NOTAUTH",
        NOTZONE = 10 => "NOTZONE",
        DSOTYPENI = 11 => "DSOTYPENI",
        BADVERS = 16 => "BADVERS",
        BADKEY = 17 => "BADKEY",
        BADTIME = 18 => "BADTIME",
        BADMODE = 19 => "BADMODE",
        BADNAME = 20 => "BADNAME",
        BADALG = 21 => "BADALG",
        BADTRUNC = 22 => "BADTRUNC",
        BADCOOKIE = 23 => "BADCOOKIE",
    }
}

impl Rcode {
    /// TSIG uses 16 for BADSIG (RFC 8945); same value as BADVERS.
    pub const BADSIG: Rcode = Rcode(16);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mnemonics() {
        assert_eq!(Rtype::AAAA.to_string(), "AAAA");
        assert_eq!(Rtype(65534).to_string(), "TYPE65534");
        assert_eq!("type65534".parse::<Rtype>().unwrap(), Rtype(65534));
        assert_eq!("aaaa".parse::<Rtype>().unwrap(), Rtype::AAAA);
        assert_eq!("NSAP-PTR".parse::<Rtype>().unwrap(), Rtype::NSAP_PTR);
        assert_eq!(Rclass(7).to_string(), "CLASS7");
        assert!("BOGUS".parse::<Rtype>().is_err());
        assert!("TYPE".parse::<Rtype>().is_err());
        assert!(Rtype::ANY.is_meta() && Rtype::OPT.is_meta() && !Rtype::A.is_meta());
    }
}
