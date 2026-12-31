//! Authoritative zones and the authoritative query path.
//!
//! Derived from Technitium DNS Server
//! `DnsServerCore/Dns/Zones/{AuthZone,ApexZone,SubDomainZone}.cs`,
//! `DnsServerCore/Dns/Trees/{AuthZoneTree,AuthZoneNode}.cs` (`FindZone`, `GetClosestValuesForZone`)
//! and `DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs` (`ImportRecords`, `Query`,
//! `InternalQuery`, `ResolveCNAME`, `DoDNAMESubstitution`, `GetAdditionalRecords`,
//! `GetReferralResponse`).
//!
//! Each tree node ([`AuthNode`]) can hold an apex zone (a hosted zone's top) and/or a parent-side
//! sub domain (a name inside the enclosing zone, such as a delegation point). Every RRset carries
//! per-record metadata ([`RecordSet`]); zone and record management is in the `manage` submodule.
//! Signed zones (loaded pre-signed or transferred) answer DO requests with RRSIGs and NSEC/NSEC3
//! proofs of non-existence (the `proof` submodule).

use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::rdata::Svcb;
use netronym_proto::{Header, Message, Name, Opcode, Rcode, Rdata, ResourceRecord, Rtype};

pub use crate::options::{ZoneKind, ZoneOptions};
use crate::record::{HistoryRecord, RecordInfo, now_secs};
use crate::tree::DomainTree;
use crate::zone_file::ZoneFileEntry;

pub const MAX_CNAME_HOPS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnssecStatus {
    #[default]
    Unsigned,
    SignedWithNsec,
    SignedWithNsec3,
}

/// Records added to or removed from a zone by one operation, with their metadata.
pub type Changes = Vec<(ResourceRecord, RecordInfo)>;

/// One RRset with the metadata of each record.
/// `records[i]` and `info[i]` always belong together.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RecordSet {
    records: Vec<ResourceRecord>,
    info: Vec<RecordInfo>,
}

impl RecordSet {
    pub fn new(records: Vec<ResourceRecord>, info: Vec<RecordInfo>) -> Self {
        debug_assert_eq!(records.len(), info.len());
        RecordSet { records, info }
    }

    pub fn records(&self) -> &[ResourceRecord] {
        &self.records
    }

    pub fn info(&self) -> &[RecordInfo] {
        &self.info
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ResourceRecord, &RecordInfo)> {
        self.records.iter().zip(&self.info)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Metadata of the record with `rdata`.
    pub fn info_for(&self, rdata: &Rdata) -> Option<&RecordInfo> {
        self.iter().find(|(r, _)| r.rdata == *rdata).map(|(_, i)| i)
    }

    pub(crate) fn info_mut(&mut self) -> &mut [RecordInfo] {
        &mut self.info
    }

    pub(crate) fn push(&mut self, record: ResourceRecord, info: RecordInfo) {
        self.records.push(record);
        self.info.push(info);
    }

    pub(crate) fn remove(&mut self, index: usize) -> (ResourceRecord, RecordInfo) {
        (self.records.remove(index), self.info.remove(index))
    }

    pub(crate) fn into_parts(self) -> (Vec<ResourceRecord>, Vec<RecordInfo>) {
        (self.records, self.info)
    }
}

/// The RRsets at one owner name.
#[derive(Debug, Clone)]
pub struct ZoneData {
    name: Name,
    /// RRsets in insertion order.
    entries: Vec<(Rtype, RecordSet)>,
    disabled: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ZoneError {
    #[error("a CNAME record cannot exist with other record types at {0}")]
    CnameConflict(Name),
    #[error("{0} is not within zone {1}")]
    OutOfZone(Name, Name),
    #[error("invalid domain name {0}")]
    InvalidName(Name),
    #[error("zone {0} must have exactly one SOA record at its apex")]
    Soa(Name),
    #[error("SOA record at {0} is not the zone apex")]
    MisplacedSoa(Name),
    #[error("zone {0} already exists")]
    Exists(Name),
    #[error("no such zone: {0}")]
    NoSuchZone(Name),
    #[error("{0}")]
    Invalid(String),
}

impl ZoneError {
    pub(crate) fn invalid(msg: impl Into<String>) -> Self {
        ZoneError::Invalid(msg.into())
    }
}

/// Records whose TTLs must agree (RFC 2181 section 5.2): the same RRset, except that RRSIGs
/// agree only with RRSIGs covering the same type, since each takes the TTL of the RRset it
/// covers (RFC 4034 section 3, RFC 4035 section 2.2).
fn same_ttl_group(a: &ResourceRecord, b: &ResourceRecord) -> bool {
    match (&a.rdata, &b.rdata) {
        (Rdata::Rrsig(x), Rdata::Rrsig(y)) => x.type_covered == y.type_covered,
        _ => true,
    }
}

/// Types that live next to anything, including a CNAME (DNSSEC metadata).
fn cname_neutral(t: Rtype) -> bool {
    matches!(t, Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3)
}

impl ZoneData {
    pub(crate) fn new(name: Name) -> Self {
        ZoneData {
            name,
            entries: Vec::new(),
            disabled: false,
        }
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    pub fn is_active(&self) -> bool {
        !self.disabled
    }

    pub fn disabled(&self) -> bool {
        self.disabled
    }

    pub fn set_disabled(&mut self, disabled: bool) {
        self.disabled = disabled;
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// All RRsets in insertion order.
    pub fn entries(&self) -> impl Iterator<Item = (Rtype, &[ResourceRecord])> {
        self.entries.iter().map(|(t, r)| (*t, r.records()))
    }

    /// All RRsets with their metadata.
    pub fn rrsets(&self) -> impl Iterator<Item = (Rtype, &RecordSet)> {
        self.entries.iter().map(|(t, r)| (*t, r))
    }

    /// The stored RRset of `rtype`, without any query processing.
    pub fn get_records(&self, rtype: Rtype) -> &[ResourceRecord] {
        self.rrset(rtype).map_or(&[], RecordSet::records)
    }

    pub fn rrset(&self, rtype: Rtype) -> Option<&RecordSet> {
        self.entries
            .iter()
            .find(|(t, _)| *t == rtype)
            .map(|(_, r)| r)
    }

    pub(crate) fn rrset_mut(&mut self, rtype: Rtype) -> Option<&mut RecordSet> {
        self.entries
            .iter_mut()
            .find(|(t, _)| *t == rtype)
            .map(|(_, r)| r)
    }

    fn has(&self, rtype: Rtype) -> bool {
        self.entries.iter().any(|(t, _)| *t == rtype)
    }

    /// True when an enabled record of `rtype` exists.
    fn has_enabled(&self, rtype: Rtype) -> bool {
        self.rrset(rtype)
            .is_some_and(|s| s.info().iter().any(|i| !i.disabled))
    }

    pub fn contains_name_server_records(&self) -> bool {
        self.has_enabled(Rtype::NS)
    }

    pub fn contains_dname_record(&self) -> bool {
        self.has_enabled(Rtype::DNAME)
    }

    /// The CNAME exclusivity rule.
    pub(crate) fn check_cname(&self, rtype: Rtype) -> Result<(), ZoneError> {
        let conflict = if rtype == Rtype::CNAME {
            self.entries
                .iter()
                .any(|(t, _)| *t != Rtype::CNAME && !cname_neutral(*t))
        } else {
            !cname_neutral(rtype) && self.has(Rtype::CNAME)
        };
        if conflict {
            return Err(ZoneError::CnameConflict(self.name.clone()));
        }
        Ok(())
    }

    /// Adds a record while importing a zone file: identical records are ignored and the whole
    /// RRset takes the newest TTL (RFC 2181 section 5.2; RRSIGs per covered type). A CNAME cannot share a name with other
    /// types except the DNSSEC types; DNAME may coexist with other data (RFC 6672
    /// section 2.4).
    pub fn import_record(
        &mut self,
        record: ResourceRecord,
        info: RecordInfo,
    ) -> Result<(), ZoneError> {
        let rtype = record.rtype;
        self.check_cname(rtype)?;
        match self.rrset_mut(rtype) {
            Some(set) => {
                for r in set
                    .records
                    .iter_mut()
                    .filter(|r| same_ttl_group(r, &record))
                {
                    r.ttl = record.ttl;
                }
                if !set.records.iter().any(|r| r.rdata == record.rdata) {
                    set.push(record, info);
                }
            }
            None => self
                .entries
                .push((rtype, RecordSet::new(vec![record], vec![info]))),
        }
        Ok(())
    }

    /// Replaces the RRset, returning the old one.
    pub(crate) fn set_rrset(
        &mut self,
        rtype: Rtype,
        set: RecordSet,
    ) -> Result<RecordSet, ZoneError> {
        self.check_cname(rtype)?;
        match self.entries.iter_mut().find(|(t, _)| *t == rtype) {
            Some((_, old)) => Ok(std::mem::replace(old, set)),
            None => {
                self.entries.push((rtype, set));
                Ok(RecordSet::default())
            }
        }
    }

    /// Removes the RRset.
    pub(crate) fn remove_rrset(&mut self, rtype: Rtype) -> Option<RecordSet> {
        let i = self.entries.iter().position(|(t, _)| *t == rtype)?;
        Some(self.entries.remove(i).1)
    }

    /// Removes one record by RDATA.
    pub(crate) fn remove_record(
        &mut self,
        rtype: Rtype,
        rdata: &Rdata,
    ) -> Option<(ResourceRecord, RecordInfo)> {
        let set = self.rrset_mut(rtype)?;
        let i = set.records.iter().position(|r| r.rdata == *rdata)?;
        let removed = set.remove(i);
        if set.is_empty() {
            self.remove_rrset(rtype);
        }
        Some(removed)
    }

    /// An identical record is a
    /// no-op; a TTL change rewrites the rest of the RRset to the new TTL (RFC 2181 section 5.2).
    /// Returns `(added, deleted)`.
    pub(crate) fn add_record(
        &mut self,
        record: ResourceRecord,
        info: RecordInfo,
    ) -> Result<(Changes, Changes), ZoneError> {
        match record.rtype {
            Rtype::CNAME | Rtype::DNAME | Rtype::SOA => {
                return Err(ZoneError::invalid(format!(
                    "use set_records for {} records",
                    record.rtype
                )));
            }
            t => self.check_cname(t)?,
        }
        let Some(set) = self.rrset_mut(record.rtype) else {
            self.entries.push((
                record.rtype,
                RecordSet::new(vec![record.clone()], vec![info.clone()]),
            ));
            return Ok((vec![(record, info)], Vec::new()));
        };
        let same = |a: &Rdata, b: &Rdata| match (a, b) {
            // FWD duplicates are judged on protocol and forwarder only.
            (Rdata::Fwd(x), Rdata::Fwd(y)) => {
                x.protocol == y.protocol && x.forwarder == y.forwarder
            }
            _ => a == b,
        };
        let mut rdata_found = false;
        for r in &set.records {
            if same(&r.rdata, &record.rdata) {
                if r.ttl == record.ttl {
                    return Ok((Vec::new(), Vec::new()));
                }
                rdata_found = true;
                break;
            }
        }
        let (mut added, mut deleted) = (Vec::new(), Vec::new());
        for (r, i) in set.records.iter_mut().zip(&set.info) {
            if r.ttl != record.ttl && same_ttl_group(r, &record) {
                deleted.push((r.clone(), i.clone()));
                r.ttl = record.ttl;
                added.push((r.clone(), i.clone()));
            }
        }
        if !rdata_found {
            added.push((record.clone(), info.clone()));
            set.push(record, info);
        }
        Ok((added, deleted))
    }

    /// A sub domain whose records are all disabled is
    /// disabled itself.
    pub(crate) fn auto_update_state(&mut self) {
        self.disabled = !self
            .entries
            .iter()
            .any(|(_, s)| s.info().iter().any(|i| !i.disabled));
    }

    /// Drops disabled records, marks the rest as used, and
    /// shuffles A/AAAA/NS for load balancing.
    fn filter<'a>(
        &self,
        rtype: Rtype,
        records: impl Iterator<Item = (&'a ResourceRecord, &'a RecordInfo)>,
    ) -> Vec<ResourceRecord> {
        if self.disabled {
            return Vec::new();
        }
        let now = now_secs();
        let mut out: Vec<ResourceRecord> = records
            .filter(|(_, i)| !i.disabled)
            .map(|(r, i)| {
                i.touch(now);
                r.clone()
            })
            .collect();
        if out.len() > 1 && matches!(rtype, Rtype::A | Rtype::AAAA | Rtype::NS) {
            fastrand::shuffle(&mut out);
        }
        out
    }

    fn append_rrsig(&self, mut records: Vec<ResourceRecord>) -> Vec<ResourceRecord> {
        let Some(covered) = records.first().map(|r| r.rtype) else {
            return records;
        };
        records.extend(
            self.get_records(Rtype::RRSIG)
                .iter()
                .filter(|r| matches!(&r.rdata, Rdata::Rrsig(s) if s.type_covered == covered))
                .cloned(),
        );
        records
    }

    fn found(&self, rtype: Rtype, stored: Rtype, dnssec_ok: bool) -> Option<Vec<ResourceRecord>> {
        let filtered = self.filter(rtype, self.rrset(stored)?.iter());
        if filtered.is_empty() {
            return None;
        }
        Some(if dnssec_ok {
            self.append_rrsig(filtered)
        } else {
            filtered
        })
    }

    /// CNAME takes precedence over the asked type, ANY returns
    /// everything except FWD/APP, and A/AAAA fall back to ANAME/ALIAS.
    pub fn query_records(&self, rtype: Rtype, dnssec_ok: bool) -> Vec<ResourceRecord> {
        match rtype {
            Rtype::APP | Rtype::FWD | Rtype::NSEC | Rtype::NSEC3 => {
                self.found(rtype, rtype, dnssec_ok).unwrap_or_default()
            }
            Rtype::ANY => self.filter(
                rtype,
                self.entries
                    .iter()
                    .filter(|(t, _)| !matches!(*t, Rtype::FWD | Rtype::APP))
                    .flat_map(|(_, s)| s.iter()),
            ),
            _ => {
                if let Some(r) = self.found(rtype, Rtype::CNAME, dnssec_ok) {
                    return r;
                }
                if let Some(r) = self.found(rtype, rtype, dnssec_ok) {
                    return r;
                }
                if matches!(rtype, Rtype::A | Rtype::AAAA) {
                    if let Some(aname) = self.rrset(Rtype::ANAME) {
                        return self.filter(rtype, aname.iter());
                    }
                    if let Some(alias) = self.rrset(Rtype::ALIAS) {
                        let matching: Vec<_> = alias
                            .iter()
                            .filter(|(r, _)| matches!(&r.rdata, Rdata::Alias(a) if a.target_type == rtype))
                            .collect();
                        if !matching.is_empty() {
                            return self.filter(rtype, matching.into_iter());
                        }
                    }
                }
                Vec::new()
            }
        }
    }

    /// Like [`Self::query_records`] but rewrites the owner of
    /// answers from a wildcard node to `qname`.
    pub fn query_records_wildcard(
        &self,
        rtype: Rtype,
        dnssec_ok: bool,
        qname: &Name,
    ) -> Vec<ResourceRecord> {
        let answers = self.query_records(rtype, dnssec_ok);
        if self.name.is_wildcard() && self.name != *qname {
            return synthesize(answers, qname);
        }
        answers
    }
}

fn synthesize(records: Vec<ResourceRecord>, qname: &Name) -> Vec<ResourceRecord> {
    records
        .into_iter()
        .map(|mut r| {
            r.name = qname.clone();
            r
        })
        .collect()
}

/// A hosted zone's apex.
#[derive(Debug, Clone)]
pub struct ApexZone {
    pub data: ZoneData,
    pub kind: ZoneKind,
    pub dnssec_status: DnssecStatus,
    pub options: ZoneOptions,
    /// Difference sequences for IXFR: for each change, the old SOA,
    /// the removed records, the new SOA and the added records.
    pub history: Vec<HistoryRecord>,
    pub last_modified: u64,
    /// Earliest time (Unix seconds) a record with an expiry TTL may be due for deletion.
    pub(crate) expiry_due: Option<u64>,
    /// Secondary and stub zones: when the zone expires unless refreshed;
    /// `None` until the first successful refresh.
    pub expiry: Option<u64>,
    /// Secondary zones: the last transfer failed ZONEMD verification, so the zone is not served.
    pub validation_failed: bool,
    /// Primary zones signed here: their private keys.
    pub dnssec_keys: Vec<signing::ZoneKey>,
    /// A safe unsigning in progress (RFC 8078 delete CDS published).
    pub unsign: Option<signing::UnsignState>,
}

impl ApexZone {
    /// Whether a secondary or stub zone has expired.
    pub fn is_expired(&self, now: u64) -> bool {
        self.kind.is_refreshed() && self.expiry.is_none_or(|e| now > e)
    }

    /// Seconds left before a secondary zone expires.
    pub fn current_expire_value(&self, now: u64) -> u32 {
        self.expiry
            .map_or(0, |e| e.saturating_sub(now))
            .try_into()
            .unwrap_or(u32::MAX)
    }

    pub(crate) fn new(data: ZoneData, kind: ZoneKind) -> Self {
        ApexZone {
            data,
            kind,
            dnssec_status: DnssecStatus::Unsigned,
            options: ZoneOptions::defaults_for(kind),
            history: Vec::new(),
            last_modified: now_secs(),
            expiry_due: None,
            expiry: None,
            validation_failed: false,
            dnssec_keys: Vec::new(),
            unsign: None,
        }
    }

    /// Updates the DNSSEC status: derived from the DNSKEY and NSEC3PARAM RRsets.
    pub(crate) fn update_dnssec_status(&mut self) {
        self.dnssec_status = if self.data.rrset(Rtype::DNSKEY).is_none() {
            DnssecStatus::Unsigned
        } else if self.data.rrset(Rtype::NSEC3PARAM).is_some() {
            DnssecStatus::SignedWithNsec3
        } else {
            DnssecStatus::SignedWithNsec
        };
    }

    /// The zone's SOA record, if loaded.
    pub fn soa(&self) -> Option<&ResourceRecord> {
        self.data.get_records(Rtype::SOA).first()
    }

    pub fn soa_data(&self) -> Option<&netronym_proto::rdata::Soa> {
        match &self.soa()?.rdata {
            Rdata::Soa(s) => Some(s),
            _ => None,
        }
    }

    pub fn name(&self) -> &Name {
        &self.data.name
    }

    /// Enabled and, for secondary and stub zones, not expired;
    /// secondary zones also not failing ZONEMD verification.
    pub fn is_active(&self) -> bool {
        self.data.is_active() && !self.is_expired(now_secs()) && !self.validation_failed
    }
}

/// A name inside a hosted zone other than its apex.
#[derive(Debug, Clone)]
pub struct SubDomainZone {
    pub data: ZoneData,
    /// Apex of the zone this name belongs to.
    pub zone: Name,
}

impl SubDomainZone {
    pub fn name(&self) -> &Name {
        &self.data.name
    }

    pub fn is_active(&self) -> bool {
        self.data.is_active()
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuthNode {
    pub apex: Option<ApexZone>,
    pub parent_side: Option<SubDomainZone>,
}

impl AuthNode {
    /// DS is answered from the parent side.
    pub fn query_records(&self, rtype: Rtype, dnssec_ok: bool) -> Vec<ResourceRecord> {
        match (&self.apex, &self.parent_side) {
            (Some(apex), _) if rtype != Rtype::DS => apex.data.query_records(rtype, dnssec_ok),
            (_, Some(ps)) => ps.data.query_records(rtype, dnssec_ok),
            _ => Vec::new(),
        }
    }
}

/// Either kind of zone found by a lookup.
#[derive(Debug, Clone, Copy)]
pub enum AuthZoneRef<'a> {
    Apex(&'a ApexZone),
    Sub(&'a SubDomainZone),
}

impl<'a> AuthZoneRef<'a> {
    pub fn data(self) -> &'a ZoneData {
        match self {
            AuthZoneRef::Apex(a) => &a.data,
            AuthZoneRef::Sub(s) => &s.data,
        }
    }

    pub fn name(self) -> &'a Name {
        &self.data().name
    }
}

/// Result of [`AuthZones::find_zone`].
#[derive(Debug, Default)]
pub struct FindResult<'a> {
    /// The zone holding the name itself (exact or wildcard match).
    pub zone: Option<AuthZoneRef<'a>>,
    /// Closest enclosing non-delegation sub domain (the highest one holding a DNAME wins).
    pub closest: Option<&'a SubDomainZone>,
    /// Deepest delegation (sub domain with NS) on the path.
    pub delegation: Option<&'a SubDomainZone>,
    /// Deepest hosted apex zone on the path.
    pub authority: Option<&'a ApexZone>,
    /// The name has descendants, so a missing name is an empty non-terminal (NODATA, not
    /// NXDOMAIN).
    pub has_subdomains: bool,
}

#[derive(Default)]
struct Closest<'a> {
    sub: Option<&'a SubDomainZone>,
    delegation: Option<&'a SubDomainZone>,
    authority: Option<&'a ApexZone>,
}

impl<'a> Closest<'a> {
    /// Updates the closest values with those at `node`.
    fn apply(&mut self, node: &'a AuthNode) {
        if let Some(apex) = &node.apex {
            if let Some(ps) = &node.parent_side {
                self.delegation = Some(ps);
            }
            self.authority = Some(apex);
            self.sub = None;
        } else if let Some(sub) = &node.parent_side {
            if sub.data.contains_name_server_records() {
                self.delegation = Some(sub);
            } else if self.sub.is_none_or(|c| !c.data.contains_dname_record()) {
                self.sub = Some(sub);
            }
        }
    }
}

/// All hosted authoritative zones.
#[derive(Debug, Clone)]
pub struct AuthZones {
    tree: DomainTree<AuthNode>,
    /// UDP payload size advertised in EDNS responses.
    pub udp_payload_size: u16,
    /// Record changes committed since [`AuthZones::begin_capture`], for the change history.
    capture: Option<Vec<Captured>>,
}

/// The records a zone gained and lost, as master file lines (DNSSEC records and the serial
/// bump left out).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    pub zone: Name,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

impl Default for AuthZones {
    fn default() -> Self {
        AuthZones {
            tree: DomainTree::new(),
            udp_payload_size: netronym_proto::edns::DEFAULT_UDP_PAYLOAD_SIZE,
            capture: None,
        }
    }
}

fn response_header(req: &Message, aa: bool, ra: bool) -> Header {
    Header {
        id: req.header.id,
        qr: true,
        opcode: Opcode::QUERY,
        aa,
        rd: req.header.rd,
        ra,
        ..Header::default()
    }
}

impl AuthZones {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts listing the record changes committed from now on.
    pub fn begin_capture(&mut self) {
        self.capture = Some(Vec::new());
    }

    /// The record changes committed since [`AuthZones::begin_capture`]; capturing stops.
    pub fn take_capture(&mut self) -> Vec<Captured> {
        self.capture.take().unwrap_or_default()
    }

    pub fn tree(&self) -> &DomainTree<AuthNode> {
        &self.tree
    }

    pub fn apex(&self, name: &Name) -> Option<&ApexZone> {
        self.tree.get(name)?.apex.as_ref()
    }

    pub fn zone_names(&self) -> impl Iterator<Item = &Name> {
        self.tree
            .iter()
            .filter_map(|(_, n)| n.apex.as_ref().map(ApexZone::name))
    }

    /// Creates a primary zone from parsed zone file entries. Every owner must be within `origin`,
    /// and the apex needs one SOA.
    pub fn load_primary(
        &mut self,
        origin: &Name,
        entries: Vec<ZoneFileEntry>,
    ) -> Result<(), ZoneError> {
        if self.apex(origin).is_some() {
            return Err(ZoneError::Exists(origin.clone()));
        }
        if !origin.is_valid_domain_name() {
            return Err(ZoneError::InvalidName(origin.clone()));
        }
        let soa_count = entries
            .iter()
            .filter(|e| e.record.rtype == Rtype::SOA && e.record.name == *origin)
            .count();
        if soa_count != 1 {
            return Err(ZoneError::Soa(origin.clone()));
        }
        let mut apex = ZoneData::new(origin.clone());
        let mut subs: DomainTree<ZoneData> = DomainTree::new();
        for e in entries {
            let r = e.record;
            if !r.name.is_subdomain_of(origin) {
                return Err(ZoneError::OutOfZone(r.name, origin.clone()));
            }
            if !r.name.is_valid_domain_name() {
                return Err(ZoneError::InvalidName(r.name));
            }
            let info = RecordInfo::with_comments(e.comment.as_deref().unwrap_or_default().trim());
            if r.name == *origin {
                apex.import_record(r, info)?;
            } else if r.rtype == Rtype::SOA {
                return Err(ZoneError::MisplacedSoa(r.name));
            } else {
                let name = r.name.clone();
                subs.get_or_insert_with(&name, || ZoneData::new(name.clone()))
                    .import_record(r, info)?;
            }
        }
        self.check_nested_glue(origin)?;
        let mut apex = ApexZone::new(apex, ZoneKind::Primary);
        apex.update_dnssec_status();
        self.absorb_nested_glue(origin);
        self.tree.get_or_insert_with(origin, AuthNode::default).apex = Some(apex);
        let subs: Vec<ZoneData> = subs.iter().map(|(_, d)| d.clone()).collect();
        let mut nested = Vec::new();
        for mut data in subs {
            let name = data.name.clone();
            if self.nested_zone(origin, &name).is_some() {
                nested.extend(data.rrsets().flat_map(|(_, s)| s.records().to_vec()));
                continue;
            }
            data.auto_update_state();
            self.tree
                .get_or_insert_with(&name, AuthNode::default)
                .parent_side = Some(SubDomainZone {
                data,
                zone: origin.clone(),
            });
        }
        if let Err(e) = self.attach_nested_glue(origin, &nested) {
            self.remove_zone(origin);
            return Err(e);
        }
        Ok(())
    }

    /// Removes a hosted zone and its sub domains (stopping at nested apex zones).
    pub fn remove_zone(&mut self, origin: &Name) -> bool {
        let Some(node) = self.tree.get_mut(origin) else {
            return false;
        };
        if node.apex.take().is_none() {
            return false;
        }
        let names: Vec<Name> = self
            .tree
            .iter_subtree(origin)
            .filter(|(_, n)| n.parent_side.as_ref().is_some_and(|s| s.zone == *origin))
            .map(|(k, _)| k)
            .collect();
        for name in names {
            if let Some(n) = self.tree.get_mut(&name) {
                n.parent_side = None;
                if n.apex.is_none() {
                    self.tree.remove(&name);
                }
            }
        }
        if self
            .tree
            .get(origin)
            .is_some_and(|n| n.apex.is_none() && n.parent_side.is_none())
        {
            self.tree.remove(origin);
        }
        true
    }

    /// Finds the zone for `name` (with wildcard handling, RFC 4592).
    pub fn find_zone(&self, name: &Name) -> FindResult<'_> {
        let walk = self.tree.walk(name);
        let mut st = Closest::default();
        // Values strictly above the name.
        let ancestors = if walk.reached() {
            &walk.path[..walk.path.len() - 1]
        } else {
            &walk.path[..]
        };
        for node in ancestors {
            if let Some(v) = node.value() {
                st.apply(v);
            }
        }
        let deepest = walk.deepest();
        let matched = if walk.reached() {
            deepest.value().map(|v| (v, deepest))
        } else {
            // The closest encloser is `deepest`; a wildcard applies only directly below it.
            deepest
                .wildcard_child()
                .and_then(|w| w.value().map(|v| (v, w)))
        };
        let Some((node, tree_node)) = matched else {
            let has_subdomains = st.authority.is_some()
                && ((walk.reached() && deepest.has_children())
                    || deepest.wildcard_child().is_some());
            return FindResult {
                zone: None,
                closest: st.sub,
                delegation: st.delegation,
                authority: st.authority,
                has_subdomains,
            };
        };
        st.apply(node);
        let (zone, closest, delegation, authority) = match (&node.apex, &node.parent_side) {
            (Some(apex), _) => (
                AuthZoneRef::Apex(apex),
                None,
                node.parent_side.as_ref(),
                Some(apex),
            ),
            (None, Some(sub)) => {
                let closest = st.sub.filter(|c| c.name() != sub.name());
                let delegation = st
                    .delegation
                    .or_else(|| sub.data.contains_name_server_records().then_some(sub));
                (AuthZoneRef::Sub(sub), closest, delegation, st.authority)
            }
            (None, None) => return FindResult::default(),
        };
        let has_subdomains = zone.data().disabled()
            && (tree_node.has_children() || deepest.wildcard_child().is_some());
        FindResult {
            zone: Some(zone),
            closest,
            delegation,
            authority,
            has_subdomains,
        }
    }

    /// The hosted apex zone enclosing `name`.
    pub fn find_apex_zone(&self, name: &Name) -> Option<&ApexZone> {
        self.find_zone(name).authority
    }

    /// A referral to the deepest delegation
    /// (or stub zone) under a hosted zone for the question, used to seed recursive resolution.
    pub fn query_closest_delegation(&self, request: &Message) -> Option<Message> {
        let question = request.question()?;
        let found = self.find_zone(&question.name);
        let apex = found.authority?;
        let Some(delegation) = found.delegation else {
            return (apex.kind == ZoneKind::Stub && apex.is_active())
                .then(|| self.stub_referral(request, apex));
        };
        let dnssec_ok = request.dnssec_ok() && apex.dnssec_status != DnssecStatus::Unsigned;
        Some(self.referral(request, dnssec_ok, delegation, apex))
    }

    /// `None` when no hosted zone is authoritative for the
    /// question. `request` must have exactly one question.
    pub fn query(&self, request: &Message, recursion_allowed: bool) -> Option<Message> {
        let question = request.question()?;
        let found = self.find_zone(&question.name);
        let apex = found.authority.filter(|a| a.is_active())?;
        if matches!(apex.kind, ZoneKind::Catalog | ZoneKind::SecondaryCatalog) {
            return Some(Self::catalog_response(request, apex));
        }
        self.internal_query(request, recursion_allowed, found, apex)
    }

    /// Catalog zones are not queried; only a catalog's
    /// SOA is answered, so secondaries can check its serial. Everything else gets an empty,
    /// non-authoritative NOERROR.
    fn catalog_response(request: &Message, apex: &ApexZone) -> Message {
        let soa = request.question().is_some_and(|q| {
            q.qtype == Rtype::SOA && q.name == *apex.name() && apex.kind == ZoneKind::Catalog
        });
        Message {
            header: response_header(request, soa, false),
            rcode: Rcode::NOERROR,
            questions: request.questions.clone(),
            answers: if soa {
                apex.data.get_records(Rtype::SOA).to_vec()
            } else {
                Vec::new()
            },
            ..Message::default()
        }
    }

    fn internal_query<'a>(
        &'a self,
        request: &Message,
        recursion_allowed: bool,
        found: FindResult<'a>,
        mut apex: &'a ApexZone,
    ) -> Option<Message> {
        let question = request.question()?;
        let qname = &question.name;
        let mut dnssec_ok = request.dnssec_ok() && apex.dnssec_status != DnssecStatus::Unsigned;
        let FindResult {
            zone,
            closest,
            delegation,
            has_subdomains,
            ..
        } = found;
        let below_apex =
            |d: &SubDomainZone, apex: &ApexZone| d.name().label_count() > apex.name().label_count();

        let Some(mut zone) = zone.filter(|z| z.data().is_active()) else {
            // Name not found.
            if let Some(d) = delegation.filter(|d| d.is_active() && below_apex(d, apex)) {
                return Some(self.referral(request, dnssec_ok, d, apex));
            }
            if apex.kind == ZoneKind::Stub {
                return Some(self.stub_referral(request, apex));
            }
            let mut rcode = Rcode::NOERROR;
            let mut answer = Vec::new();
            let mut authority = Vec::new();
            if let Some(c) = closest {
                let a = c.data.query_records(Rtype::DNAME, dnssec_ok);
                if a.first().is_some_and(|r| r.rtype == Rtype::DNAME) {
                    answer = self.dname_substitution(
                        question.name.clone(),
                        question.qtype,
                        dnssec_ok,
                        a,
                        &mut rcode,
                    );
                } else {
                    authority = c.data.query_records(Rtype::APP, false);
                }
            }
            if answer.is_empty() && authority.is_empty() {
                let a = apex.data.query_records(Rtype::DNAME, dnssec_ok);
                if a.first().is_some_and(|r| r.rtype == Rtype::DNAME) {
                    answer = self.dname_substitution(
                        question.name.clone(),
                        question.qtype,
                        dnssec_ok,
                        a,
                        &mut rcode,
                    );
                } else {
                    authority = apex.data.query_records(Rtype::APP, false);
                    if authority.is_empty() && apex.kind.is_forwarder() {
                        // No DNAME or APP record: conditional forwarding.
                        return Some(self.forwarder_response(request, None, closest, apex));
                    }
                    if authority.is_empty() {
                        if !has_subdomains {
                            rcode = Rcode::NXDOMAIN;
                        }
                        authority = apex.data.query_records(Rtype::SOA, dnssec_ok);
                        if dnssec_ok {
                            authority.extend(self.nxdomain_proof(qname, apex, has_subdomains));
                        }
                    }
                }
            }
            return Some(Message {
                header: response_header(request, true, recursion_allowed),
                rcode,
                questions: request.questions.clone(),
                answers: answer,
                authority,
                ..Message::default()
            });
        };

        // Name found.
        if question.qtype == Rtype::DS {
            if let AuthZoneRef::Apex(_) = zone {
                // DS lives on the parent side of the zone cut.
                let d = delegation.filter(|d| d.is_active() && !below_apex(d, apex))?;
                let parent = self.apex(&d.zone).filter(|p| p.is_active())?;
                zone = AuthZoneRef::Sub(d);
                if request.dnssec_ok() {
                    dnssec_ok = parent.dnssec_status != DnssecStatus::Unsigned;
                }
            }
        } else if let Some(d) = delegation.filter(|d| d.is_active() && below_apex(d, apex)) {
            return Some(self.referral(request, dnssec_ok, d, apex));
        }

        let mut rcode = Rcode::NOERROR;
        let mut answer = Vec::new();
        let mut authority = Vec::new();
        let mut additional = Vec::new();
        let mut options = Vec::new();

        if let Some(c) = closest {
            let a = c.data.query_records(Rtype::DNAME, dnssec_ok);
            if a.first().is_some_and(|r| r.rtype == Rtype::DNAME) {
                answer = self.dname_substitution(
                    qname.clone(),
                    question.qtype,
                    dnssec_ok,
                    a,
                    &mut rcode,
                );
            }
        }
        if answer.is_empty() && qname.label_count() > apex.name().label_count() {
            let a = apex.data.query_records(Rtype::DNAME, dnssec_ok);
            if a.first().is_some_and(|r| r.rtype == Rtype::DNAME) {
                answer = self.dname_substitution(
                    qname.clone(),
                    question.qtype,
                    dnssec_ok,
                    a,
                    &mut rcode,
                );
            }
        }

        if answer.is_empty() {
            // A stub zone holds no authoritative data, only where to find it.
            // Forwarder zones hold a placeholder SOA they are not authoritative for.
            let hidden_soa = question.qtype == Rtype::SOA
                && apex.kind.is_forwarder()
                && matches!(zone, AuthZoneRef::Apex(_));
            if apex.kind != ZoneKind::Stub && !hidden_soa {
                answer = zone.data().query_records(question.qtype, dnssec_ok);
            }
            if answer.is_empty() {
                // NODATA.
                if question.qtype == Rtype::DS {
                    if apex.name() == qname {
                        // Child side apex: the parent zone answers for DS.
                        let parent = qname.parent().unwrap_or_else(Name::root);
                        apex = self
                            .find_zone(&parent)
                            .authority
                            .filter(|a| a.is_active())?;
                    }
                } else if let Some(d) = delegation.filter(|d| d.is_active() && below_apex(d, apex))
                {
                    return Some(self.referral(request, dnssec_ok, d, apex));
                } else if apex.kind == ZoneKind::Stub {
                    return Some(self.stub_referral(request, apex));
                }
                authority = zone.data().query_records(Rtype::APP, false);
                if authority.is_empty() && apex.kind.is_forwarder() {
                    // No APP record: conditional forwarding.
                    return Some(self.forwarder_response(
                        request,
                        Some(zone.data()),
                        closest,
                        apex,
                    ));
                }
                if authority.is_empty() {
                    authority = apex.data.query_records(Rtype::SOA, dnssec_ok);
                    if dnssec_ok {
                        authority.extend(self.nodata_proof(qname, zone, apex));
                    }
                }
            } else {
                if zone.name().is_wildcard() && zone.name() != qname {
                    answer = synthesize(answer, qname);
                    if dnssec_ok {
                        let proof = self.nxdomain_proof(qname, apex, true);
                        if !proof.is_empty() {
                            authority = proof;
                        }
                    }
                }
                if let Some(last) = answer.last().cloned()
                    && last.rtype != question.qtype
                    && question.qtype != Rtype::ANY
                {
                    match last.rtype {
                        Rtype::CNAME => {
                            self.resolve_cname(question.qtype, dnssec_ok, last, &mut answer)
                        }
                        Rtype::ANAME | Rtype::ALIAS => {
                            authority = apex.data.get_records(Rtype::SOA).to_vec();
                        }
                        _ => {}
                    }
                }
                match question.qtype {
                    Rtype::SOA => {
                        // RFC 7314 EDNS EXPIRE.
                        let asked = request.edns.as_ref().is_some_and(|e| {
                            e.options
                                .iter()
                                .any(|o| matches!(o, EdnsOption::Expire(None)))
                        });
                        if asked && let AuthZoneRef::Apex(z) = zone {
                            match z.kind {
                                ZoneKind::Primary => {
                                    if let Some(soa) = z.soa_data() {
                                        options.push(EdnsOption::Expire(Some(soa.expire)));
                                    }
                                }
                                ZoneKind::Secondary => options.push(EdnsOption::Expire(Some(
                                    z.current_expire_value(now_secs()),
                                ))),
                                _ => {}
                            }
                        }
                    }
                    Rtype::NS | Rtype::MX | Rtype::SRV | Rtype::SVCB | Rtype::HTTPS => {
                        additional = self.additional_records(&answer, dnssec_ok);
                    }
                    _ => {}
                }
            }
        }

        Some(Message {
            header: response_header(request, true, recursion_allowed),
            rcode,
            questions: request.questions.clone(),
            answers: answer,
            authority,
            additional,
            edns: Some(Edns {
                udp_payload_size: self.udp_payload_size,
                dnssec_ok,
                options,
                ..Edns::default()
            }),
        })
    }

    /// Follows CNAMEs through exactly matching hosted names.
    fn resolve_cname(
        &self,
        qtype: Rtype,
        dnssec_ok: bool,
        mut last: ResourceRecord,
        answer: &mut Vec<ResourceRecord>,
    ) {
        for _ in 0..MAX_CNAME_HOPS {
            let Rdata::Cname(target) = &last.rdata else {
                return;
            };
            if last.name == *target {
                return;
            }
            let Some(node) = self.tree.get(target) else {
                return;
            };
            let records = node.query_records(qtype, dnssec_ok);
            let Some(next) = records.last().cloned() else {
                return;
            };
            if next.rtype != Rtype::CNAME {
                answer.extend(records);
                return;
            }
            if answer
                .iter()
                .any(|r| r.rtype == Rtype::CNAME && r.rdata == next.rdata)
            {
                return;
            }
            answer.extend(records);
            last = next;
        }
    }

    /// DNAME substitution. Sets YXDOMAIN when the substituted name is invalid.
    fn dname_substitution(
        &self,
        qname: Name,
        qtype: Rtype,
        dnssec_ok: bool,
        answer: Vec<ResourceRecord>,
        rcode: &mut Rcode,
    ) -> Vec<ResourceRecord> {
        let Some(dname) = answer.first() else {
            return answer;
        };
        let Rdata::Dname(target) = &dname.rdata else {
            return answer;
        };
        let substituted = qname
            .replace_suffix(&dname.name, target)
            .ok()
            .filter(Name::is_valid_domain_name);
        let Some(result) = substituted else {
            *rcode = Rcode::YXDOMAIN;
            return answer;
        };
        let cname = ResourceRecord::new(qname, dname.ttl, Rdata::Cname(result));
        let mut list = answer.clone();
        list.push(cname.clone());
        self.resolve_cname(qtype, dnssec_ok, cname, &mut list);
        list
    }

    /// Additional records (glue and target addresses for NS/MX/SRV/SVCB/HTTPS).
    fn additional_records(&self, refs: &[ResourceRecord], dnssec_ok: bool) -> Vec<ResourceRecord> {
        let mut out = Vec::new();
        for r in refs {
            match &r.rdata {
                Rdata::Ns(target) => match self.ns_glue(r) {
                    Some(glue) => out.extend(glue.iter().cloned()),
                    None => self.resolve_additional(r, target, dnssec_ok, &mut out),
                },
                Rdata::Mx(mx) => self.resolve_additional(r, &mx.exchange, dnssec_ok, &mut out),
                Rdata::Srv(srv) => self.resolve_additional(r, &srv.target, dnssec_ok, &mut out),
                Rdata::Svcb(svcb) | Rdata::Https(svcb) => {
                    let target = if svcb.priority == 0 {
                        // AliasMode: "." means the service does not exist (RFC 9460).
                        if svcb.target.is_root() || svcb.target == r.name {
                            continue;
                        }
                        svcb.target.clone()
                    } else if svcb.target.is_root() {
                        r.name.clone()
                    } else {
                        svcb.target.clone()
                    };
                    self.resolve_additional(r, &target, dnssec_ok, &mut out);
                }
                _ => {}
            }
        }
        out
    }

    /// Glue stored with an NS record.
    fn ns_glue(&self, ns: &ResourceRecord) -> Option<&[ResourceRecord]> {
        let node = self.tree.get(&ns.name)?;
        [
            node.parent_side.as_ref().map(|s| &s.data),
            node.apex.as_ref().map(|a| &a.data),
        ]
        .into_iter()
        .flatten()
        .find_map(|d| d.rrset(Rtype::NS)?.info_for(&ns.rdata))
        .map(|i| i.glue.as_slice())
        .filter(|g| !g.is_empty())
    }

    fn resolve_additional(
        &self,
        ref_record: &ResourceRecord,
        domain: &Name,
        dnssec_ok: bool,
        out: &mut Vec<ResourceRecord>,
    ) {
        let mut ref_record = ref_record.clone();
        let mut domain = domain.clone();
        for _ in 0..MAX_CNAME_HOPS {
            let Some(zone) = self
                .find_zone(&domain)
                .zone
                .filter(|z| z.data().is_active())
            else {
                return;
            };
            let data = zone.data();
            let is_svcb = matches!(ref_record.rtype, Rtype::SVCB | Rtype::HTTPS);
            if is_svcb && svcb_of(&ref_record).is_some_and(|s| s.priority == 0) {
                let records = data.query_records_wildcard(ref_record.rtype, dnssec_ok, &domain);
                if let Some(first) = records
                    .first()
                    .filter(|f| f.rtype == ref_record.rtype)
                    .cloned()
                    && let Some(svcb) = svcb_of(&first)
                {
                    let target = svcb.target.clone();
                    let priority = svcb.priority;
                    out.extend(records);
                    if priority == 0 {
                        if target.is_root() || target == first.name {
                            return;
                        }
                        if out.iter().any(|r| r.name == target) {
                            return;
                        }
                        domain = target;
                        ref_record = first;
                        continue;
                    } else if !target.is_root() {
                        domain = target;
                        ref_record = first;
                        continue;
                    }
                }
            }
            let (mut has_a, mut has_aaaa) = (false, false);
            if matches!(ref_record.rtype, Rtype::SRV | Rtype::SVCB | Rtype::HTTPS) {
                for r in out.iter().filter(|r| r.name == domain) {
                    has_a |= r.rtype == Rtype::A;
                    has_aaaa |= r.rtype == Rtype::AAAA;
                }
            }
            for (rtype, have) in [(Rtype::A, has_a), (Rtype::AAAA, has_aaaa)] {
                if !have {
                    let records = data.query_records_wildcard(rtype, dnssec_ok, &domain);
                    if records.first().is_some_and(|r| r.rtype == rtype) {
                        out.extend(records);
                    }
                }
            }
            return;
        }
    }

    /// The referral response for a stub zone: its NS records (all of them, as stored)
    /// and their glue or in-zone addresses.
    fn stub_referral(&self, request: &Message, apex: &ApexZone) -> Message {
        let now = now_secs();
        let authority: Vec<ResourceRecord> = apex
            .data
            .rrset(Rtype::NS)
            .map(|s| {
                s.iter()
                    .map(|(r, i)| {
                        i.touch(now);
                        r.clone()
                    })
                    .collect()
            })
            .unwrap_or_default();
        let additional = self.additional_records(&authority, false);
        Message {
            header: response_header(request, false, false),
            rcode: Rcode::NOERROR,
            questions: request.questions.clone(),
            authority,
            additional,
            ..Message::default()
        }
    }

    /// The FWD records of the name, else of its closest
    /// encloser, else of the zone apex. A name with NS records there gets a referral instead.
    fn forwarder_response(
        &self,
        request: &Message,
        zone: Option<&ZoneData>,
        closest: Option<&SubDomainZone>,
        apex: &ApexZone,
    ) -> Message {
        let referral = |data: &ZoneData| {
            let authority = data.query_records(Rtype::NS, false);
            let additional = self.additional_records(&authority, false);
            Message {
                header: response_header(request, false, false),
                rcode: Rcode::NOERROR,
                questions: request.questions.clone(),
                authority,
                additional,
                ..Message::default()
            }
        };
        let candidates = zone
            .into_iter()
            .chain(closest.map(|c| &c.data))
            .chain(std::iter::once(&apex.data));
        let mut authority = Vec::new();
        for data in candidates {
            if data.contains_name_server_records() {
                return referral(data);
            }
            authority = data.query_records(Rtype::FWD, false);
            if !authority.is_empty() {
                break;
            }
        }
        Message {
            header: response_header(request, false, false),
            rcode: Rcode::NOERROR,
            questions: request.questions.clone(),
            authority,
            ..Message::default()
        }
    }

    fn referral(
        &self,
        request: &Message,
        dnssec_ok: bool,
        delegation: &SubDomainZone,
        apex: &ApexZone,
    ) -> Message {
        let mut authority = delegation.data.query_records(Rtype::NS, false);
        if dnssec_ok {
            let ds = delegation.data.query_records(Rtype::DS, true);
            if ds.is_empty() {
                if let Some(q) = request.question() {
                    authority.extend(self.nodata_proof(
                        &q.name,
                        AuthZoneRef::Sub(delegation),
                        apex,
                    ));
                }
            } else {
                authority.extend(ds);
            }
        }
        let additional = self.additional_records(&authority, dnssec_ok);
        Message {
            header: response_header(request, false, false),
            rcode: Rcode::NOERROR,
            questions: request.questions.clone(),
            authority,
            additional,
            ..Message::default()
        }
    }
}

fn svcb_of(r: &ResourceRecord) -> Option<&Svcb> {
    match &r.rdata {
        Rdata::Svcb(s) | Rdata::Https(s) => Some(s),
        _ => None,
    }
}

mod catalog;
pub mod convert;
#[cfg(test)]
mod forwarder_tests;
mod manage;
mod proof;
#[cfg(test)]
mod proof_tests;
mod secondary;
pub mod signing;
mod update;
mod xfr;
mod zonemd;
pub use catalog::{
    CatalogChanges, acl_to_apl, apl_to_acl, query_access_acl, query_access_from_acl, transfer_acl,
    transfer_from_acl,
};
pub use manage::{PrimaryZoneDefaults, placeholder_soa};
pub use xfr::{ZoneNameServer, condense};
pub use zonemd::{ParentDs, ZONEMD_SCHEME_SIMPLE, ZONEMD_SHA384, ZONEMD_SHA512, ZonemdOutcome};

#[cfg(test)]
mod tests;
