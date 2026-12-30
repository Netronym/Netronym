//! A scope's state and the DHCP conversation (RFC 2131 section 4.3), without sockets or clocks:
//! the caller passes the request, the server identifier (the address the request reached) and the
//! time.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dhcp/Scope.cs` and
//! `DnsServerCore/Dhcp/DhcpServer.cs` (GPL-3.0), translated to Rust and modified.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::config::{ScopeSettings, u, vendor_match};
use crate::message::{Message, hex_dashed};
use crate::options::{ClientFqdn, DhcpOption, MessageType, code, fqdn_flags};

/// How long an offer holds its address, seconds.
pub const OFFER_SECS: u64 = 60;

/// A lease (or offer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// Option 61, or the hardware type and address, in hex.
    #[serde(with = "hex")]
    pub client_id: Vec<u8>,
    #[serde(with = "hex")]
    pub mac: Vec<u8>,
    pub address: Ipv4Addr,
    /// The full name when the scope has a domain, else the client's host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    /// Unix seconds.
    pub obtained: u64,
    pub expires: u64,
    #[serde(default)]
    pub reserved: bool,
}

mod hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::message::hex_dashed(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        crate::config::parse_hex(&s).ok_or_else(|| serde::de::Error::custom("bad hex"))
    }
}

impl Lease {
    pub fn hardware_address(&self) -> String {
        hex_dashed(&self.mac)
    }
}

/// What a message changed, for DNS registration and logging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A lease was granted or renewed.
    Leased(Lease),
    /// A lease ended (released, declined, expired, replaced or renamed).
    Released(Lease),
}

/// The outcome of one request.
#[derive(Debug, Default)]
pub struct Processed {
    pub reply: Option<Message>,
    pub events: Vec<Event>,
    /// An address offered for the first time (worth a ping check before sending).
    pub new_offer: Option<Ipv4Addr>,
}

impl Processed {
    fn reply(m: Message) -> Processed {
        Processed {
            reply: Some(m),
            ..Processed::default()
        }
    }
}

/// Sanitizes a host name: letters, digits, `-`, `_`, `.`; spaces become `-`.
pub fn sanitize_host_name(h: &str) -> Option<String> {
    let s: String = h
        .chars()
        .filter_map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => Some(c.to_ascii_lowercase()),
            ' ' => Some('-'),
            _ => None,
        })
        .collect();
    let s = s.trim_matches(['.', '-']).to_string();
    (!s.is_empty() && s.len() <= 63 * 2 && s.split('.').all(|l| !l.is_empty() && l.len() <= 63))
        .then_some(s)
}

/// A scope: settings, leases, offers.
#[derive(Debug)]
pub struct Scope {
    pub settings: ScopeSettings,
    leases: HashMap<Vec<u8>, Lease>,
    offers: HashMap<Vec<u8>, Lease>,
    /// Address → time it may be offered again (declined or found in use).
    conflicts: HashMap<u32, u64>,
    last_offered: u32,
}

impl Scope {
    pub fn new(settings: ScopeSettings) -> Scope {
        let last_offered = settings.start.wrapping_sub(1);
        Scope {
            settings,
            leases: HashMap::new(),
            offers: HashMap::new(),
            conflicts: HashMap::new(),
            last_offered,
        }
    }

    pub fn name(&self) -> &str {
        &self.settings.config.name
    }

    /// Restores saved leases (those still valid for this scope).
    pub fn restore(&mut self, leases: Vec<Lease>, now: u64) {
        for l in leases {
            if l.expires > now && self.settings.in_network(l.address) {
                self.leases.insert(l.client_id.clone(), l);
            }
        }
    }

    /// Current leases, by address.
    pub fn leases(&self) -> Vec<Lease> {
        let mut v: Vec<Lease> = self.leases.values().cloned().collect();
        v.sort_by_key(|l| u(l.address));
        v
    }

    /// The addresses leased to `mac`.
    pub fn addresses_of(&self, mac: &[u8]) -> Vec<Ipv4Addr> {
        self.leases
            .values()
            .filter(|l| l.mac == mac)
            .map(|l| l.address)
            .collect()
    }

    /// Replaces the settings, keeping leases; leases the new settings cannot keep end.
    pub fn reconfigure(&mut self, settings: ScopeSettings) -> Vec<Event> {
        self.settings = settings;
        self.offers.clear();
        // A new reservation for a client's current address makes its lease reserved; a removed
        // reservation leaves a dynamic lease where the address is still in the pool.
        for l in self.leases.values_mut() {
            let reservation = self.settings.reservation_for(&l.mac);
            if !l.reserved && reservation.is_some_and(|r| r.address == l.address) {
                l.reserved = true;
            } else if l.reserved
                && reservation.is_none()
                && self.settings.in_range(l.address)
                && !self.settings.excluded(l.address)
                && !self.settings.reserved_address(l.address)
            {
                l.reserved = false;
            }
        }
        let gone: Vec<Vec<u8>> = self
            .leases
            .values()
            .filter(|l| !self.lease_still_valid(l))
            .map(|l| l.client_id.clone())
            .collect();
        gone.into_iter()
            .filter_map(|id| self.leases.remove(&id).map(Event::Released))
            .collect()
    }

    fn lease_still_valid(&self, l: &Lease) -> bool {
        if l.reserved {
            return self
                .settings
                .reservation_for(&l.mac)
                .is_some_and(|r| r.address == l.address);
        }
        self.settings.in_range(l.address)
            && !self.settings.excluded(l.address)
            && !self.settings.reserved_address(l.address)
    }

    /// Ends leases and offers past their time.
    pub fn expire(&mut self, now: u64) -> Vec<Event> {
        self.offers.retain(|_, o| o.obtained + OFFER_SECS > now);
        self.conflicts.retain(|_, until| *until > now);
        let gone: Vec<Vec<u8>> = self
            .leases
            .values()
            .filter(|l| l.expires <= now)
            .map(|l| l.client_id.clone())
            .collect();
        gone.into_iter()
            .filter_map(|id| self.leases.remove(&id).map(Event::Released))
            .collect()
    }

    /// Marks `a` in use by someone else (a ping answered, or a client declined it).
    pub fn conflict(&mut self, a: Ipv4Addr, now: u64) {
        self.conflicts
            .insert(u(a), now + u64::from(self.settings.lease_secs));
        self.offers.retain(|_, o| o.address != a);
    }

    /// Removes the lease of `client_id`.
    pub fn remove_lease(&mut self, client_id: &[u8]) -> Option<Event> {
        self.leases.remove(client_id).map(Event::Released)
    }

    /// The lease time for the client with `mac`: its reservation's, else the scope's.
    fn lease_secs_for(&self, mac: &[u8]) -> u32 {
        self.settings
            .reservation_for(mac)
            .and_then(|r| r.lease_hours)
            .filter(|h| *h > 0)
            .map_or(self.settings.lease_secs, |h| h.saturating_mul(3600))
    }

    fn client_id(&self, req: &Message) -> Vec<u8> {
        req.client_id(self.settings.config.ignore_client_id)
    }

    fn locally_administered(req: &Message) -> bool {
        req.htype == 1 && req.chaddr.first().is_some_and(|b| b & 2 != 0)
    }

    /// The client's reservation, unless its address is leased to another client.
    fn reservation(&self, req: &Message, id: &[u8]) -> Option<crate::config::Reservation> {
        let r = self.settings.reservation_for(&req.chaddr)?;
        let taken = self
            .leases
            .values()
            .any(|l| l.address == r.address && l.client_id != id);
        (!taken).then(|| r.clone())
    }

    fn available(&self, a: u32, id: &[u8], now: u64) -> bool {
        let addr = Ipv4Addr::from(a);
        a != self.settings.network
            && a != self.settings.broadcast
            && !self.settings.infrastructure(addr)
            && !self.settings.excluded(addr)
            && !self.settings.reserved_address(addr)
            && !self.conflicts.get(&a).is_some_and(|until| *until > now)
            && !self
                .leases
                .values()
                .any(|l| l.address == addr && l.client_id != id)
            && !self
                .offers
                .values()
                .any(|o| o.address == addr && o.client_id != id)
    }

    fn new_lease(
        &self,
        req: &Message,
        id: Vec<u8>,
        address: Ipv4Addr,
        reserved: bool,
        now: u64,
    ) -> Lease {
        Lease {
            client_id: id,
            mac: req.chaddr.clone(),
            address,
            host_name: None,
            obtained: now,
            expires: now + u64::from(self.lease_secs_for(&req.chaddr)),
            reserved,
        }
    }

    /// The offer for a request; `bool`: the address is newly picked.
    fn offer(&mut self, req: &Message, now: u64) -> (Option<Lease>, bool) {
        let id = self.client_id(req);
        let c = &self.settings.config;
        if let Some(existing) = self.leases.get(&id).cloned() {
            if existing.reserved {
                if self
                    .reservation(req, &id)
                    .is_some_and(|r| r.address == existing.address)
                {
                    return (Some(existing), false);
                }
            } else if self.lease_still_valid(&existing) && self.reservation(req, &id).is_none() {
                if c.block_locally_administered && Self::locally_administered(req) {
                    return (None, false);
                }
                return (Some(existing), false);
            }
            // The lease no longer fits the settings: offer anew (the lease ends on REQUEST).
        }
        if let Some(r) = self.reservation(req, &id) {
            let o = self.new_lease(req, id.clone(), r.address, true, now);
            self.offers.insert(id, o.clone());
            return (Some(o), false);
        }
        if c.allow_only_reserved {
            return (None, false);
        }
        if c.block_locally_administered && Self::locally_administered(req) {
            return (None, false);
        }
        let secs = self.lease_secs_for(&req.chaddr);
        if let Some(o) = self.offers.get_mut(&id) {
            o.obtained = now;
            o.expires = now + u64::from(secs);
            return (Some(o.clone()), false);
        }
        let mut pick = req
            .requested_ip()
            .filter(|a| self.settings.in_range(*a) && self.available(u(*a), &id, now))
            .map(u);
        if pick.is_none() {
            let (start, end) = (self.settings.start, self.settings.end);
            let mut a = self.last_offered;
            let mut steps = 0u64;
            let size = u64::from(end - start) + 1;
            while steps <= size {
                a = if a >= end || a < start { start } else { a + 1 };
                steps += 1;
                if let Some(x) = self.settings.exclusion_end(a) {
                    steps += u64::from(x.min(end).saturating_sub(a));
                    a = x.min(end);
                    continue;
                }
                if self.available(a, &id, now) {
                    pick = Some(a);
                    break;
                }
            }
            if let Some(p) = pick {
                self.last_offered = p;
            }
        }
        let Some(a) = pick else {
            return (None, false);
        };
        let o = self.new_lease(req, id.clone(), Ipv4Addr::from(a), false, now);
        self.offers.insert(id, o.clone());
        (Some(o), true)
    }

    fn fqdn_reply(&self, req: &Message, reserved_host: Option<&str>) -> Option<ClientFqdn> {
        let f = req.client_fqdn()?;
        let domain = self.settings.domain.as_deref()?;
        let mut flags = f.flags & fqdn_flags::E;
        if !self.settings.config.dns_updates {
            flags |= fqdn_flags::N
                | if f.flags & fqdn_flags::S != 0 {
                    fqdn_flags::O
                } else {
                    0
                };
        } else if f.flags & fqdn_flags::N != 0 || f.flags & fqdn_flags::S == 0 {
            flags |= fqdn_flags::S | fqdn_flags::O;
        } else {
            flags |= fqdn_flags::S;
        }
        let name = if let Some(h) = reserved_host.and_then(sanitize_host_name) {
            format!("{h}.{domain}")
        } else {
            match f.name.as_deref() {
                None | Some("") => format!(
                    "{}.{domain}",
                    req.host_name().and_then(|h| sanitize_host_name(&h))?
                ),
                Some(n) if n.ends_with(&format!(".{domain}")) => n.to_string(),
                Some(n) => {
                    let first = n.split('.').next().unwrap_or(n);
                    format!("{first}.{domain}")
                }
            }
        };
        Some(ClientFqdn {
            flags,
            name: Some(name),
            complete: true,
        })
    }

    /// The lease's name.
    fn lease_name(
        &self,
        req: &Message,
        reserved_host: Option<&str>,
        fqdn: Option<&ClientFqdn>,
    ) -> Option<String> {
        let Some(domain) = self.settings.domain.as_deref() else {
            return req.host_name();
        };
        if let Some(h) = reserved_host.and_then(sanitize_host_name) {
            return Some(format!("{h}.{domain}"));
        }
        if let Some(n) = fqdn.and_then(|f| f.name.clone()) {
            return Some(n);
        }
        req.host_name()
            .and_then(|h| sanitize_host_name(&h))
            .map(|h| format!("{h}.{domain}"))
    }

    /// `kind`, server id, lease times, then what the client asked
    /// for (or a default set).
    fn options(
        &self,
        reply: &mut Message,
        req: &Message,
        server_id: Ipv4Addr,
        kind: MessageType,
        reserved_host: Option<&str>,
        fqdn: Option<&ClientFqdn>,
    ) {
        let s = &self.settings;
        let c = &s.config;
        let o = &mut reply.options;
        let set = |o: &mut crate::Options, v: DhcpOption| {
            let _ = o.set(v);
        };
        set(o, DhcpOption::MessageType(kind));
        set(o, DhcpOption::ServerId(server_id));
        if kind == MessageType::Offer
            || req.message_type() == Some(MessageType::Request)
            || kind == MessageType::Ack && req.message_type() == Some(MessageType::Discover)
        {
            let secs = self.lease_secs_for(&req.chaddr);
            set(o, DhcpOption::LeaseTime(secs));
            set(o, DhcpOption::RenewalTime(secs / 2));
            set(
                o,
                DhcpOption::RebindingTime((u64::from(secs) * 7 / 8) as u32),
            );
        }
        let dns: Vec<Ipv4Addr> = c.dns_servers.clone().unwrap_or_else(|| vec![server_id]);
        let prl = req.parameter_request_list();
        let defaults = [
            code::SUBNET_MASK,
            code::DOMAIN_NAME,
            code::DOMAIN_SEARCH,
            code::ROUTER,
            code::DNS_SERVERS,
            code::NETBIOS_NAME_SERVERS,
            code::NTP_SERVERS,
            code::CLASSLESS_STATIC_ROUTE,
        ];
        let wanted: Vec<u8> = if req.options.raw(code::PARAMETER_REQUEST_LIST).is_some() {
            prl
        } else {
            defaults.to_vec()
        };
        for code in wanted {
            match code {
                code::SUBNET_MASK => {
                    set(o, DhcpOption::SubnetMask(Ipv4Addr::from(s.mask)));
                    set(o, DhcpOption::BroadcastAddress(Ipv4Addr::from(s.broadcast)));
                }
                code::HOST_NAME => {
                    if let Some(h) = reserved_host.and_then(sanitize_host_name) {
                        set(o, DhcpOption::HostName(h));
                    }
                }
                code::DOMAIN_NAME => {
                    if let Some(d) = &s.domain {
                        set(o, DhcpOption::DomainName(d.clone()));
                        if let Some(f) = fqdn {
                            set(o, DhcpOption::ClientFqdn(f.clone()));
                        }
                    }
                }
                code::DOMAIN_SEARCH if !c.domain_search.is_empty() => {
                    set(o, DhcpOption::DomainSearch(c.domain_search.clone()))
                }
                code::ROUTER => {
                    if let Some(r) = c.router {
                        set(o, DhcpOption::Router(vec![r]));
                    }
                }
                code::DNS_SERVERS if !dns.is_empty() => set(o, DhcpOption::DnsServers(dns.clone())),
                code::NETBIOS_NAME_SERVERS if !c.wins_servers.is_empty() => {
                    set(o, DhcpOption::NetBiosNameServers(c.wins_servers.clone()))
                }
                code::NTP_SERVERS if !c.ntp_servers.is_empty() => {
                    set(o, DhcpOption::NtpServers(c.ntp_servers.clone()))
                }
                code::CLASSLESS_STATIC_ROUTE if !s.routes.is_empty() => {
                    set(o, DhcpOption::ClasslessStaticRoutes(s.routes.clone()))
                }
                code::CAPWAP_AC if !c.capwap_controllers.is_empty() => {
                    set(o, DhcpOption::CapwapAc(c.capwap_controllers.clone()))
                }
                code::TFTP_SERVERS if !c.tftp_servers.is_empty() => {
                    set(o, DhcpOption::TftpServers(c.tftp_servers.clone()))
                }
                other => {
                    if let Some((_, v)) = s.generic.iter().find(|(gc, _)| *gc == other) {
                        o.set_raw(other, v.clone());
                    }
                }
            }
        }
        if let Some(class) = req
            .options
            .raw(code::VENDOR_CLASS)
            .filter(|_| !s.vendor.is_empty())
        {
            let class = String::from_utf8_lossy(class).into_owned();
            let found = s
                .vendor
                .iter()
                .find(|(k, _)| *k == class)
                .or_else(|| s.vendor.iter().find(|(k, _)| k.is_empty()))
                .map(|(_, v)| (class.clone(), v.clone()))
                .or_else(|| {
                    s.vendor
                        .iter()
                        .find_map(|(k, v)| vendor_match(k, &class).map(|m| (m, v.clone())))
                });
            if let Some((class, info)) = found {
                o.set_raw(code::VENDOR_CLASS, class.into_bytes());
                o.set_raw(code::VENDOR_SPECIFIC, info);
            }
        }
    }

    fn nak(req: &Message, server_id: Ipv4Addr) -> Processed {
        let mut r = req.reply(MessageType::Nak);
        let _ = r.options.set(DhcpOption::ServerId(server_id));
        let _ = r
            .options
            .set(DhcpOption::Message("address not available".into()));
        Processed::reply(r)
    }

    fn boot_fields(&self, reply: &mut Message, server_id: Ipv4Addr) {
        let c = &self.settings.config;
        reply.siaddr = c.next_server.unwrap_or(server_id);
        reply.sname = c.server_host_name.clone().unwrap_or_default();
        reply.file = c.boot_file_name.clone().unwrap_or_default();
    }

    /// Answers one request.
    pub fn process(&mut self, req: &Message, server_id: Ipv4Addr, now: u64) -> Processed {
        if req.op != crate::message::BOOTREQUEST || !self.settings.config.enabled {
            return Processed::default();
        }
        match req.message_type() {
            Some(MessageType::Discover) => self.discover(req, server_id, now),
            Some(MessageType::Request) => self.request(req, server_id, now),
            Some(MessageType::Decline) => self.decline(req, server_id, now),
            Some(MessageType::Release) => self.release(req, server_id),
            Some(MessageType::Inform) => self.inform(req, server_id),
            _ => Processed::default(),
        }
    }

    fn reserved_host(&self, req: &Message, id: &[u8]) -> Option<String> {
        self.settings.domain.as_ref()?;
        self.reservation(req, id).and_then(|r| r.host_name)
    }

    fn discover(&mut self, req: &Message, server_id: Ipv4Addr, now: u64) -> Processed {
        let c = &self.settings.config;
        if !req.sname.is_empty() && Some(&req.sname) != c.server_host_name.as_ref() {
            return Processed::default();
        }
        if !req.file.is_empty() && Some(&req.file) != c.boot_file_name.as_ref() {
            return Processed::default();
        }
        let (Some(offer), fresh) = self.offer(req, now) else {
            return Processed::default();
        };
        let id = self.client_id(req);
        let reserved_host = self.reserved_host(req, &id);
        let fqdn = self.fqdn_reply(req, reserved_host.as_deref());
        // RFC 4039: commit at once when both sides want it. A fresh address is not ping
        // checked first; scopes that need that should not turn rapid commit on.
        let rapid = self.settings.config.rapid_commit
            && req
                .options
                .raw(crate::options::code::RAPID_COMMIT)
                .is_some();
        let mut events = Vec::new();
        let kind = if rapid {
            let mut lease = offer.clone();
            lease.host_name = self.lease_name(req, reserved_host.as_deref(), fqdn.as_ref());
            lease.mac = req.chaddr.clone();
            lease.obtained = now;
            lease.expires = now + u64::from(self.lease_secs_for(&req.chaddr));
            self.offers.remove(&id);
            if let Some(old) = self.leases.get(&id)
                && (old.address != lease.address || old.host_name != lease.host_name)
            {
                events.push(Event::Released(old.clone()));
            }
            self.leases.insert(id.clone(), lease.clone());
            events.push(Event::Leased(lease));
            MessageType::Ack
        } else {
            MessageType::Offer
        };
        let mut reply = req.reply(kind);
        reply.yiaddr = offer.address;
        self.boot_fields(&mut reply, server_id);
        self.options(
            &mut reply,
            req,
            server_id,
            kind,
            reserved_host.as_deref(),
            fqdn.as_ref(),
        );
        if rapid {
            reply
                .options
                .set_raw(crate::options::code::RAPID_COMMIT, Vec::new());
        }
        Processed {
            reply: Some(reply),
            events,
            new_offer: (fresh && !rapid).then_some(offer.address),
        }
    }

    fn current(&self, id: &[u8]) -> Option<Lease> {
        self.offers.get(id).or_else(|| self.leases.get(id)).cloned()
    }

    fn request(&mut self, req: &Message, server_id: Ipv4Addr, now: u64) -> Processed {
        let id = self.client_id(req);
        let lease = match (req.server_id(), req.requested_ip()) {
            // SELECTING: the client answers an offer.
            (Some(sid), Some(requested)) => {
                if sid != server_id {
                    // It took another server's offer.
                    self.offers.remove(&id);
                    return Processed::default();
                }
                match self.current(&id) {
                    Some(l) if l.address == requested => l,
                    _ => return Self::nak(req, server_id),
                }
            }
            (Some(_), None) => return Processed::default(),
            // INIT-REBOOT: the client asks to keep an address it had.
            (None, Some(requested)) => match self.current(&id) {
                Some(l) if l.address == requested => l,
                Some(_) => return Self::nak(req, server_id),
                // RFC 2131 4.3.2: silent without a record, unless the address is wrong here.
                None if self.settings.in_network(requested) => return Processed::default(),
                None => return Self::nak(req, server_id),
            },
            // RENEWING or REBINDING: ciaddr holds the address.
            (None, None) => {
                if req.ciaddr.is_unspecified() {
                    return Processed::default();
                }
                match self.current(&id) {
                    Some(l) if l.address == req.ciaddr => l,
                    _ => return Self::nak(req, server_id),
                }
            }
        };
        let mut events = Vec::new();
        let reservation = self.reservation(req, &id);
        let fits = if lease.reserved {
            reservation
                .as_ref()
                .is_some_and(|r| r.address == lease.address)
        } else {
            reservation.is_none() && self.lease_still_valid(&lease)
        };
        if !fits {
            self.offers.remove(&id);
            if let Some(old) = self.leases.remove(&id) {
                events.push(Event::Released(old));
            }
            let mut p = Self::nak(req, server_id);
            p.events = events;
            return p;
        }
        let reserved_host = self.reserved_host(req, &id);
        let fqdn = self.fqdn_reply(req, reserved_host.as_deref());
        let mut lease = lease;
        lease.host_name = self.lease_name(req, reserved_host.as_deref(), fqdn.as_ref());
        lease.mac = req.chaddr.clone();
        lease.obtained = now;
        lease.expires = now + u64::from(self.lease_secs_for(&req.chaddr));
        self.offers.remove(&id);
        if let Some(old) = self.leases.get(&id)
            && (old.address != lease.address || old.host_name != lease.host_name)
        {
            events.push(Event::Released(old.clone()));
        }
        self.leases.insert(id, lease.clone());
        events.push(Event::Leased(lease.clone()));
        let mut reply = req.reply(MessageType::Ack);
        reply.yiaddr = lease.address;
        self.boot_fields(&mut reply, server_id);
        self.options(
            &mut reply,
            req,
            server_id,
            MessageType::Ack,
            reserved_host.as_deref(),
            fqdn.as_ref(),
        );
        Processed {
            reply: Some(reply),
            events,
            new_offer: None,
        }
    }

    fn decline(&mut self, req: &Message, server_id: Ipv4Addr, now: u64) -> Processed {
        let (Some(sid), Some(addr)) = (req.server_id(), req.requested_ip()) else {
            return Processed::default();
        };
        if sid != server_id {
            return Processed::default();
        }
        let id = self.client_id(req);
        if self.current(&id).is_none_or(|l| l.address != addr) {
            return Processed::default();
        }
        self.offers.remove(&id);
        let mut p = Processed::default();
        if let Some(l) = self.leases.remove(&id) {
            p.events.push(Event::Released(l));
        }
        // RFC 2131 4.3.3: the address is in use; do not offer it for a while.
        self.conflict(addr, now);
        p
    }

    fn release(&mut self, req: &Message, server_id: Ipv4Addr) -> Processed {
        if req.server_id() != Some(server_id) {
            return Processed::default();
        }
        let id = self.client_id(req);
        let mut p = Processed::default();
        if self
            .leases
            .get(&id)
            .is_some_and(|l| l.address == req.ciaddr)
            && let Some(l) = self.leases.remove(&id)
        {
            p.events.push(Event::Released(l));
        }
        p
    }

    fn inform(&mut self, req: &Message, server_id: Ipv4Addr) -> Processed {
        let mut reply = req.reply(MessageType::Ack);
        reply.siaddr = self.settings.config.next_server.unwrap_or(server_id);
        let fqdn = self.fqdn_reply(req, None);
        self.options(
            &mut reply,
            req,
            server_id,
            MessageType::Ack,
            None,
            fqdn.as_ref(),
        );
        Processed::reply(reply)
    }
}

#[cfg(test)]
mod tests;
