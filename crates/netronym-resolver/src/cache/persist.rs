//! Saving the cache on shutdown and loading it at start (`cache.bin`).
//!
//! The format is Netronym's own (`NRC` + version): records in DNS wire form with their DNSSEC
//! status, and each expiry as seconds left at the time of saving. Time spent stopped counts:
//! entries that expired meanwhile (past serve-stale when it is on) are not loaded, and the rest
//! keep only the time they had left. The aggressive NSEC index (RFC 8198) starts empty and fills
//! from new answers.

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netronym_proto::edns::{read_options, write_options};
use netronym_proto::net::Subnet;
use netronym_proto::{DnssecStatus, Name, Rcode, Reader, ResourceRecord, Rtype, WireError, Writer};

use super::{
    CacheZone, CachedRecord, Data, DnsCache, Entries, Expiry, RRset, Special, SpecialKind,
};

const MAGIC: &[u8; 3] = b"NRC";
const VERSION: u8 = 1;

fn status_code(s: DnssecStatus) -> u8 {
    match s {
        DnssecStatus::Unknown => 0,
        DnssecStatus::Disabled => 1,
        DnssecStatus::Secure => 2,
        DnssecStatus::Insecure => 3,
        DnssecStatus::Bogus => 4,
        DnssecStatus::Indeterminate => 5,
    }
}

fn status_of(c: u8) -> DnssecStatus {
    match c {
        1 => DnssecStatus::Disabled,
        2 => DnssecStatus::Secure,
        3 => DnssecStatus::Insecure,
        4 => DnssecStatus::Bogus,
        5 => DnssecStatus::Indeterminate,
        _ => DnssecStatus::Unknown,
    }
}

fn kind_code(k: SpecialKind) -> u8 {
    match k {
        SpecialKind::Negative => 0,
        SpecialKind::Failure => 1,
        SpecialKind::Blocked => 2,
        SpecialKind::Bad => 3,
    }
}

fn kind_of(c: u8) -> Result<SpecialKind, WireError> {
    Ok(match c {
        0 => SpecialKind::Negative,
        1 => SpecialKind::Failure,
        2 => SpecialKind::Blocked,
        3 => SpecialKind::Bad,
        _ => return Err(WireError::RdataLength("cache entry kind")),
    })
}

/// Seconds from `now` to `t` (negative when past).
fn secs_left(t: Instant, now: Instant) -> i64 {
    if t >= now {
        i64::try_from((t - now).as_secs()).unwrap_or(i64::MAX)
    } else {
        -i64::try_from((now - t).as_secs()).unwrap_or(i64::MAX)
    }
}

fn at(secs: i64, now: Instant) -> Instant {
    if secs >= 0 {
        now + Duration::from_secs(secs as u64)
    } else {
        now.checked_sub(Duration::from_secs(secs.unsigned_abs()))
            .unwrap_or(now)
    }
}

fn write_i64(w: &mut Writer, v: i64) {
    w.bytes(&v.to_be_bytes());
}

fn read_i64(r: &mut Reader<'_>) -> Result<i64, WireError> {
    let b = r.bytes(8)?;
    Ok(i64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn write_expiry(w: &mut Writer, e: &Expiry, now: Instant) {
    write_i64(w, secs_left(e.expires, now));
    write_i64(w, secs_left(e.stale_expires, now));
    w.u8(u8::from(e.reset));
}

fn read_expiry(r: &mut Reader<'_>, now: Instant, offline: i64) -> Result<Expiry, WireError> {
    let expires = read_i64(r)?.saturating_sub(offline);
    let stale = read_i64(r)?.saturating_sub(offline);
    Ok(Expiry {
        expires: at(expires, now),
        stale_expires: at(stale, now),
        reset: r.u8()? != 0,
    })
}

fn write_record(w: &mut Writer, rr: &ResourceRecord) -> Result<(), WireError> {
    rr.write(w)?;
    w.u8(status_code(rr.dnssec));
    Ok(())
}

fn read_record(r: &mut Reader<'_>) -> Result<ResourceRecord, WireError> {
    let mut rr = ResourceRecord::read(r)?;
    rr.dnssec = status_of(r.u8()?);
    Ok(rr)
}

fn write_cached(w: &mut Writer, c: &CachedRecord, now: Instant) -> Result<(), WireError> {
    write_record(w, &c.rr)?;
    write_expiry(w, &c.exp, now);
    for list in [&c.glue, &c.rrsigs, &c.nsecs] {
        write_cached_list(w, list, now)?;
    }
    Ok(())
}

fn write_cached_list(w: &mut Writer, list: &[CachedRecord], now: Instant) -> Result<(), WireError> {
    w.u32(list.len() as u32);
    for c in list {
        write_cached(w, c, now)?;
    }
    Ok(())
}

fn read_cached(r: &mut Reader<'_>, now: Instant, offline: i64) -> Result<CachedRecord, WireError> {
    let rr = read_record(r)?;
    let exp = read_expiry(r, now, offline)?;
    let glue = read_cached_list(r, now, offline)?;
    let rrsigs = read_cached_list(r, now, offline)?;
    let nsecs = read_cached_list(r, now, offline)?;
    Ok(CachedRecord {
        rr,
        exp,
        glue,
        rrsigs,
        nsecs,
    })
}

fn read_cached_list(
    r: &mut Reader<'_>,
    now: Instant,
    offline: i64,
) -> Result<Vec<CachedRecord>, WireError> {
    let n = r.u32()? as usize;
    let mut v = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        v.push(read_cached(r, now, offline)?);
    }
    Ok(v)
}

fn write_subnet(w: &mut Writer, s: Option<Subnet>) {
    match s {
        None => w.u8(0),
        Some(s) => {
            match s.address() {
                std::net::IpAddr::V4(a) => {
                    w.u8(4);
                    w.bytes(&a.octets());
                }
                std::net::IpAddr::V6(a) => {
                    w.u8(6);
                    w.bytes(&a.octets());
                }
            }
            w.u8(s.prefix());
        }
    }
}

fn read_subnet(r: &mut Reader<'_>) -> Result<Option<Subnet>, WireError> {
    let ip: std::net::IpAddr = match r.u8()? {
        0 => return Ok(None),
        4 => {
            let b = r.bytes(4)?;
            std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).into()
        }
        6 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(r.bytes(16)?);
            std::net::Ipv6Addr::from(o).into()
        }
        _ => return Err(WireError::RdataLength("cache subnet")),
    };
    Ok(Some(Subnet::new(ip, r.u8()?)))
}

fn write_rrset(w: &mut Writer, rtype: Rtype, set: &RRset, now: Instant) -> Result<(), WireError> {
    w.u16(rtype.0);
    write_subnet(w, set.ecs);
    match &set.data {
        Data::Records(list) => {
            w.u8(0);
            write_cached_list(w, list, now)?;
        }
        Data::Special(s, exp) => {
            w.u8(1);
            w.u8(kind_code(s.kind));
            w.u16(s.rcode.0);
            for list in [&s.answer, &s.authority, &s.additional] {
                write_cached_list(w, list, now)?;
            }
            let pos = w.begin_length();
            write_options(&s.options, w)?;
            w.end_length(pos)?;
            write_expiry(w, exp, now);
        }
    }
    Ok(())
}

fn read_rrset(r: &mut Reader<'_>, now: Instant, offline: i64) -> Result<(Rtype, RRset), WireError> {
    let rtype = Rtype(r.u16()?);
    let ecs = read_subnet(r)?;
    let data = match r.u8()? {
        0 => Data::Records(read_cached_list(r, now, offline)?),
        1 => {
            let kind = kind_of(r.u8()?)?;
            let rcode = Rcode(r.u16()?);
            let answer = read_cached_list(r, now, offline)?;
            let authority = read_cached_list(r, now, offline)?;
            let additional = read_cached_list(r, now, offline)?;
            let len = r.u16()? as usize;
            let options = read_options(&mut r.sub(len)?)?;
            let exp = read_expiry(r, now, offline)?;
            Data::Special(
                Box::new(Special {
                    kind,
                    rcode,
                    answer,
                    authority,
                    additional,
                    options,
                }),
                exp,
            )
        }
        _ => return Err(WireError::RdataLength("cache entry")),
    };
    Ok((
        rtype,
        RRset {
            data,
            ecs,
            last_used: super::LastUsed::new(now),
        },
    ))
}

fn write_entries(w: &mut Writer, entries: &Entries, now: Instant) -> Result<(), WireError> {
    w.u32(entries.len() as u32);
    for (t, set) in entries {
        write_rrset(w, *t, set, now)?;
    }
    Ok(())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl DnsCache {
    /// Writes the cache to `path` (atomically); returns the number of entries saved.
    pub fn save_to(&self, path: &Path) -> io::Result<usize> {
        let now = Instant::now();
        let mut w = Writer::new();
        let mut count = 0;
        {
            let g = self.lock();
            w.bytes(MAGIC);
            w.u8(VERSION);
            write_i64(&mut w, unix_now());
            w.u32(g.zones.len() as u32);
            let bad = |e: WireError| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
            for (name, zone) in &g.zones {
                w.name(
                    name,
                    netronym_proto::wire::Compression::Never,
                    netronym_proto::wire::Canonical::Preserve,
                );
                write_entries(&mut w, &zone.entries, now).map_err(bad)?;
                w.u32(zone.ecs_entries.len() as u32);
                for entries in zone.ecs_entries.values() {
                    write_entries(&mut w, entries, now).map_err(bad)?;
                }
                count += zone.total();
            }
        }
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(w.as_slice())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(count)
    }

    /// Adds the entries saved in `path` that are still usable; returns how many were loaded.
    /// Entries already in the cache stay.
    pub fn load_from(&self, path: &Path) -> io::Result<usize> {
        let mut data = Vec::new();
        std::fs::File::open(path)?.read_to_end(&mut data)?;
        let bad = |e: WireError| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
        let mut r = Reader::new(&data);
        if r.bytes(3).map_err(bad)? != MAGIC || r.u8().map_err(bad)? != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a Netronym cache file of this version",
            ));
        }
        let offline = (unix_now() - read_i64(&mut r).map_err(bad)?).max(0);
        let now = Instant::now();
        let serve_stale = self.settings().serve_stale;
        let zones = r.u32().map_err(bad)?;
        let mut loaded = 0;
        let mut g = self.lock();
        for _ in 0..zones {
            let name = Name::read(&mut r).map_err(bad)?;
            let mut zone = CacheZone::default();
            let read_set = |r: &mut Reader<'_>, into: &mut Entries| -> Result<(), WireError> {
                for _ in 0..r.u32()? {
                    let (t, set) = read_rrset(r, now, offline)?;
                    if !set.is_expired(serve_stale, now) {
                        into.insert(t, set);
                    }
                }
                Ok(())
            };
            read_set(&mut r, &mut zone.entries).map_err(bad)?;
            for _ in 0..r.u32().map_err(bad)? {
                let mut entries = Entries::new();
                read_set(&mut r, &mut entries).map_err(bad)?;
                if let Some(subnet) = entries.values().next().and_then(|s| s.ecs) {
                    zone.ecs_entries.insert(subnet, entries);
                }
            }
            if zone.is_empty() {
                continue;
            }
            let existing = g.zones.entry(name).or_default();
            let before = existing.total();
            for (t, set) in zone.entries {
                existing.entries.entry(t).or_insert(set);
            }
            for (subnet, entries) in zone.ecs_entries {
                let target = existing.ecs_entries.entry(subnet).or_default();
                for (t, set) in entries {
                    target.entry(t).or_insert(set);
                }
            }
            let added = existing.total() - before;
            g.total += added as i64;
            g.peak = g.peak.max(g.total);
            loaded += added;
        }
        drop(g);
        self.remove_expired();
        Ok(loaded)
    }
}
