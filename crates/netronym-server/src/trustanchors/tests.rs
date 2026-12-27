use netronym_dnssec::{SigningKey, sign_rrset};

use super::*;

const KSK: u16 = Dnskey::FLAG_ZONE | Dnskey::FLAG_SEP;
const REVOKED: u16 = KSK | Dnskey::FLAG_REVOKE;
const DAY: u64 = 86_400;

fn key(seed: u8) -> SigningKey {
    SigningKey::ed25519_from_seed(&[seed; 32]).unwrap()
}

fn dnskey(k: &SigningKey, flags: u16) -> ResourceRecord {
    ResourceRecord::new(Name::root(), 172_800, Rdata::Dnskey(k.dnskey(flags)))
}

/// The DNSKEY RRset of `published` keys, signed by `signers`.
fn rrset(
    published: &[(&SigningKey, u16)],
    signers: &[(&SigningKey, u16)],
    now: u64,
) -> (Vec<ResourceRecord>, Vec<ResourceRecord>) {
    let set: Vec<ResourceRecord> = published.iter().map(|(k, f)| dnskey(k, *f)).collect();
    let sigs = signers
        .iter()
        .map(|(k, f)| {
            sign_rrset(
                &set,
                k,
                k.dnskey(*f).key_tag(),
                &Name::root(),
                (now - 3600) as u32,
                (now + 20 * DAY) as u32,
            )
            .unwrap()
        })
        .collect();
    (set, sigs)
}

fn ds(k: &SigningKey) -> ResourceRecord {
    let d = create_ds(&Name::root(), &k.dnskey(KSK), DigestType::SHA256).unwrap();
    ResourceRecord::new(Name::root(), 0, Rdata::Ds(d))
}

fn tags(anchors: &[ResourceRecord]) -> Vec<u16> {
    let mut v: Vec<u16> = anchors
        .iter()
        .filter_map(ds_of)
        .map(|d| d.key_tag)
        .collect();
    v.sort();
    v.dedup();
    v
}

fn tag(k: &SigningKey) -> u16 {
    k.dnskey(KSK).key_tag()
}

#[test]
fn rollover_with_hold_down_and_revocation() {
    let (k1, k2) = (key(1), key(2));
    let configured = vec![ds(&k1)];
    let mut m = ManagedAnchors::default();
    let t0 = 1_900_000_000;

    // KSK-2 appears next to KSK-1, signed by KSK-1: pending for 30 days.
    let (set, sigs) = rrset(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], t0);
    assert!(m.observe(&set, &sigs, &configured, t0).changed);
    assert_eq!(tags(&m.anchors(&configured)), [tag(&k1)]);
    let (set, sigs) = rrset(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], t0 + 29 * DAY);
    m.observe(&set, &sigs, &configured, t0 + 29 * DAY);
    assert_eq!(
        tags(&m.anchors(&configured)),
        [tag(&k1)],
        "still in hold-down"
    );
    let t = t0 + 31 * DAY;
    let (set, sigs) = rrset(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], t);
    assert!(m.observe(&set, &sigs, &configured, t).changed);
    let mut both = vec![tag(&k1), tag(&k2)];
    both.sort();
    assert_eq!(tags(&m.anchors(&configured)), both);

    // The zone switches to KSK-2 and revokes KSK-1 (self-signed): KSK-1 is no longer trusted,
    // even though it is a configured anchor.
    let t = t + 10 * DAY;
    let (set, sigs) = rrset(
        &[(&k1, REVOKED), (&k2, KSK)],
        &[(&k2, KSK), (&k1, REVOKED)],
        t,
    );
    let out = m.observe(&set, &sigs, &configured, t);
    assert!(out.changed, "{out:?}");
    assert_eq!(tags(&m.anchors(&configured)), [tag(&k2)]);
    // KSK-1 disappears; it is forgotten after the remove hold-down, still not trusted.
    let (set, sigs) = rrset(&[(&k2, KSK)], &[(&k2, KSK)], t + DAY);
    m.observe(&set, &sigs, &configured, t + DAY);
    assert_eq!(m.keys.len(), 2);
    assert_eq!(tags(&m.anchors(&configured)), [tag(&k2)]);
    let t = t + 31 * DAY;
    let (set, sigs) = rrset(&[(&k2, KSK)], &[(&k2, KSK)], t);
    m.observe(&set, &sigs, &configured, t);
    assert_eq!(m.keys.len(), 1, "the revoked key is forgotten");
    // Forgotten, the configured KSK-1 would be trusted again: that is the operator's list.
    assert_eq!(tags(&m.anchors(&[])), [tag(&k2)]);

    // State survives a restart.
    let dir = tempfile::tempdir().unwrap();
    let path = state_path(dir.path());
    assert_eq!(ManagedAnchors::load(&path).unwrap(), None);
    m.save(&path).unwrap();
    assert_eq!(ManagedAnchors::load(&path).unwrap(), Some(m));
}

#[test]
fn only_trusted_signatures_count() {
    let (k1, k2, k3) = (key(1), key(2), key(3));
    let configured = vec![ds(&k1)];
    let mut m = ManagedAnchors::default();
    let t0 = 1_900_000_000;
    // Signed only by a key nobody trusts: ignored, nothing learned.
    let (set, sigs) = rrset(&[(&k1, KSK), (&k3, KSK)], &[(&k3, KSK)], t0);
    let out = m.observe(&set, &sigs, &configured, t0);
    assert!(!out.changed && m.keys.is_empty(), "{out:?}");
    // A revocation not signed by the revoked key itself is ignored.
    let (set, sigs) = rrset(&[(&k1, REVOKED), (&k2, KSK)], &[(&k1, KSK)], t0);
    m.observe(&set, &sigs, &configured, t0);
    assert!(m.keys.iter().all(|k| k.state != AnchorState::Revoked));
    // A pending key that goes away starts over.
    let (set, sigs) = rrset(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], t0);
    m.observe(&set, &sigs, &configured, t0);
    let (set, sigs) = rrset(&[(&k1, KSK)], &[(&k1, KSK)], t0 + DAY);
    m.observe(&set, &sigs, &configured, t0 + DAY);
    assert!(m.keys.iter().all(|k| k.state != AnchorState::AddPending));
    // A trusted key that goes missing stays trusted.
    let t = t0 + 2 * DAY;
    let (set, sigs) = rrset(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], t);
    m.observe(&set, &sigs, &configured, t);
    let t = t + 31 * DAY;
    let (set, sigs) = rrset(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], t);
    m.observe(&set, &sigs, &configured, t);
    let (set, sigs) = rrset(&[(&k2, KSK)], &[(&k2, KSK)], t + DAY);
    m.observe(&set, &sigs, &configured, t + DAY);
    let mut both = vec![tag(&k1), tag(&k2)];
    both.sort();
    assert_eq!(tags(&m.anchors(&configured)), both);
    assert!(m.keys.iter().any(|k| k.state == AnchorState::Missing));
}

#[test]
fn refresh_intervals() {
    // The root DNSKEY RRset: TTL 2 days, signatures valid for weeks.
    assert_eq!(refresh_interval(172_800, 15 * DAY), DAY);
    assert_eq!(retry_interval(172_800, 15 * DAY), 17_280);
    assert_eq!(refresh_interval(60, 60), 3600, "at least an hour");
    assert_eq!(
        refresh_interval(u32::MAX, 100 * DAY),
        15 * DAY,
        "at most 15 days"
    );
}
