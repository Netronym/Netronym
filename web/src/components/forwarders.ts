// Well-known public resolvers, for the forwarder quick select.

export type Proto = "udp" | "tcp" | "tls" | "https" | "quic";

interface Provider {
  name: string;
  v4: string[];
  v6: string[];
  /** Plain DNS (UDP and TCP) is offered. */
  plain?: boolean;
  /** TLS (and QUIC) server name. */
  tls?: string;
  doh?: string;
  quic?: boolean;
}

const PROVIDERS: Provider[] = [
  { name: "Cloudflare", v4: ["1.1.1.1", "1.0.0.1"], v6: ["2606:4700:4700::1111", "2606:4700:4700::1001"], plain: true, tls: "cloudflare-dns.com", doh: "https://cloudflare-dns.com/dns-query" },
  { name: "Cloudflare (malware blocking)", v4: ["1.1.1.2", "1.0.0.2"], v6: ["2606:4700:4700::1112", "2606:4700:4700::1002"], plain: true, tls: "security.cloudflare-dns.com", doh: "https://security.cloudflare-dns.com/dns-query" },
  { name: "Cloudflare (family)", v4: ["1.1.1.3", "1.0.0.3"], v6: ["2606:4700:4700::1113", "2606:4700:4700::1003"], plain: true, tls: "family.cloudflare-dns.com", doh: "https://family.cloudflare-dns.com/dns-query" },
  { name: "Google", v4: ["8.8.8.8", "8.8.4.4"], v6: ["2001:4860:4860::8888", "2001:4860:4860::8844"], plain: true, tls: "dns.google", doh: "https://dns.google/dns-query" },
  { name: "Quad9", v4: ["9.9.9.9", "149.112.112.112"], v6: ["2620:fe::fe", "2620:fe::9"], plain: true, tls: "dns.quad9.net", doh: "https://dns.quad9.net/dns-query" },
  { name: "Quad9 (with ECS)", v4: ["9.9.9.11", "149.112.112.11"], v6: ["2620:fe::11", "2620:fe::fe:11"], plain: true, tls: "dns11.quad9.net", doh: "https://dns11.quad9.net/dns-query" },
  { name: "Quad9 (unsecured)", v4: ["9.9.9.10", "149.112.112.10"], v6: ["2620:fe::10", "2620:fe::fe:10"], plain: true, tls: "dns10.quad9.net", doh: "https://dns10.quad9.net/dns-query" },
  { name: "AdGuard", v4: ["94.140.14.14", "94.140.15.15"], v6: ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"], plain: true, tls: "dns.adguard-dns.com", doh: "https://dns.adguard-dns.com/dns-query", quic: true },
  { name: "AdGuard (family)", v4: ["94.140.14.15", "94.140.15.16"], v6: ["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"], plain: true, tls: "family.adguard-dns.com", doh: "https://family.adguard-dns.com/dns-query", quic: true },
  { name: "AdGuard (unfiltered)", v4: ["94.140.14.140", "94.140.14.141"], v6: ["2a10:50c0::1:ff", "2a10:50c0::2:ff"], plain: true, tls: "unfiltered.adguard-dns.com", doh: "https://unfiltered.adguard-dns.com/dns-query", quic: true },
  { name: "Mullvad", v4: ["194.242.2.2"], v6: ["2a07:e340::2"], tls: "dns.mullvad.net", doh: "https://dns.mullvad.net/dns-query" },
  { name: "Mullvad (ad blocking)", v4: ["194.242.2.3"], v6: ["2a07:e340::3"], tls: "adblock.dns.mullvad.net", doh: "https://adblock.dns.mullvad.net/dns-query" },
  { name: "OpenDNS", v4: ["208.67.222.222", "208.67.220.220"], v6: ["2620:119:35::35", "2620:119:53::53"], plain: true, doh: "https://doh.opendns.com/dns-query" },
  { name: "OpenDNS (FamilyShield)", v4: ["208.67.222.123", "208.67.220.123"], v6: ["2620:119:35::123", "2620:119:53::123"], plain: true, doh: "https://doh.familyshield.opendns.com/dns-query" },
];

export interface Preset {
  id: string;
  provider: string;
  proto: Proto;
  ipv6: boolean;
  /** Forwarder addresses as written in the forwarders list (primary first). */
  addresses: string[];
}

const PROTO_LABEL: Record<Proto, string> = { udp: "UDP", tcp: "TCP", tls: "TLS", https: "HTTPS", quic: "QUIC" };

export function presetLabel(p: Preset): string {
  return `${p.provider} (${PROTO_LABEL[p.proto]}${p.ipv6 ? " IPv6" : ""})`;
}

function address(p: Provider, proto: Proto, ip: string, v6: boolean): string {
  const bracketed = v6 ? `[${ip}]` : ip;
  switch (proto) {
    case "udp":
      return ip;
    case "tcp":
      return `tcp://${bracketed}`;
    case "tls":
      return `tls://${p.tls} (${bracketed})`;
    case "quic":
      return `quic://${p.tls} (${bracketed})`;
    case "https":
      return `${p.doh} (${bracketed})`;
  }
}

/** Every preset: each provider over each protocol it offers, IPv4 and IPv6. */
export const PRESETS: Preset[] = PROVIDERS.flatMap((p) => {
  const protos: Proto[] = [...(p.plain ? (["udp", "tcp"] as Proto[]) : []), ...(p.tls ? (["tls"] as Proto[]) : []), ...(p.doh ? (["https"] as Proto[]) : []), ...(p.quic && p.tls ? (["quic"] as Proto[]) : [])];
  return protos.flatMap((proto) =>
    [false, true].map((ipv6) => ({
      id: `${p.name}|${proto}|${ipv6 ? 6 : 4}`,
      provider: p.name,
      proto,
      ipv6,
      addresses: (ipv6 ? p.v6 : p.v4).map((ip) => address(p, proto, ip, ipv6)),
    })),
  );
});

/** A FWD record's data (`PROTOCOL ADDRESS`) for a forwarder address, quoted when needed. */
export function fwdData(proto: Proto, addr: string): string {
  return `${proto} ${/[\s"]/.test(addr) ? `"${addr.replace(/"/g, '\\"')}"` : addr}`;
}
