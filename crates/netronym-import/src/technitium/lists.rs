//! `allowed.config` ("AZ"), `blocked.config` ("BZ") and `blocklist.config` ("BL").
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/ZoneManagers/AllowedZoneManager.cs`,
//! `DnsServerCore/Dns/ZoneManagers/BlockedZoneManager.cs` and
//! `DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs` (the config readers) (GPL-3.0),
//! translated to Rust and modified.

use super::binary::{ReadResult, Reader};

/// The domains of an allowed or blocked zones file (`magic` "AZ" or "BZ").
pub fn parse_zones(what: &str, magic: &str, data: &[u8]) -> ReadResult<Vec<String>> {
    let mut r = Reader::new(what, data);
    r.magic(magic)?;
    match r.u8()? {
        1 => {}
        v => return r.err(format!("version {v} is not supported")),
    }
    let n = r.i32()?;
    if n < 0 {
        return r.err("negative count");
    }
    (0..n).map(|_| r.short_string()).collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockListConfig {
    pub urls: Vec<String>,
    pub update_interval_hours: i32,
}

pub fn parse_block_lists(data: &[u8]) -> ReadResult<BlockListConfig> {
    let mut r = Reader::new("blocklist.config", data);
    r.magic("BL")?;
    match r.u8()? {
        1 => {}
        v => return r.err(format!("version {v} is not supported")),
    }
    let n = r.u8()?;
    let mut urls = Vec::new();
    for _ in 0..n {
        urls.push(r.short_string()?);
    }
    let update_interval_hours = r.i32()?;
    r.date_time_ms()?;
    Ok(BlockListConfig {
        urls,
        update_interval_hours,
    })
}
