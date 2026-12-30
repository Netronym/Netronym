// Device names from routers, DHCP servers, lease files and mDNS (`[runtime_clients]` in
// netronym.toml, through GET/PATCH /settings), with each source's status.
import { Alert, Badge, Button, Card, Code, Group, Modal, NumberInput, PasswordInput, Select, SimpleGrid, Stack, Switch, Table, Text, TextInput, Title } from "@mantine/core";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { ListInput } from "../../components/ListInput";
import { confirmDelete, showError } from "../../components/util";

type Json = Record<string, unknown>;
type Source = Schemas["SourceConfig"];
type SourceType = Schemas["SourceType"];
type TestResult = Schemas["ClientSourceTestResult"];

const SECRET = "********";

/** A source as sent when saved: `previous_name` (a rename) is only used to find the saved secrets. */
type Saved = Source & { previous_name?: string };

/** Scheme, host and port (the scheme's default when none is given) of a URL, as far as secrets are concerned. */
function placeOf(url: string | null | undefined): string {
  try {
    const u = new URL(url ?? "");
    return `${u.protocol}//${u.hostname.toLowerCase()}:${u.port || (u.protocol === "https:" ? "443" : "80")}`;
  } catch {
    return "";
  }
}

/** Whether the saved secrets no longer apply: another type, place or certificate checking. */
function secretsReset(a: Source, b: Source): boolean {
  return a.type !== b.type || placeOf(a.url) !== placeOf(b.url) || (a.tls_verify ?? true) !== (b.tls_verify ?? true) || (a.tls_ca ?? null) !== (b.tls_ca ?? null);
}

export const SOURCE_TYPES: { value: SourceType; label: string; help: string }[] = [
  { value: "unifi", label: "UniFi", help: "A UniFi OS console (UDM, UCG, Cloud Key) or the UniFi Network application. An API key (Network 9+: Settings → Control Plane → Integrations), or a local read-only user." },
  { value: "opnsense", label: "OPNsense", help: "DHCP leases (Kea, ISC or Dnsmasq). An API key and secret (System → Access → Users → API keys) of a user allowed the DHCP lease pages." },
  { value: "mikrotik", label: "MikroTik", help: "RouterOS 7 REST API (www-ssl service). A user in a group with the read, api and rest-api policies." },
  { value: "fritzbox", label: "FRITZ!Box", help: "TR-064 host list: http://fritz.box:49000 or https://fritz.box:49443. A user of the box, or turn on Allow access for applications (Home Network → Network → Network Settings)." },
  { value: "technitium", label: "Technitium DNS Server", help: "Its DHCP leases. An API token (Administration → Sessions → Create Token) of a user with DHCP Server view permission." },
  { value: "lease_file", label: "Lease file", help: "A lease file on this server: dnsmasq (/var/lib/misc/dnsmasq.leases, OpenWrt /tmp/dhcp.leases), ISC dhcpd (dhcpd.leases) or Kea (kea-leases4.csv). Read again when it changes." },
];

/** The label of a source type, e.g. "UniFi". */
export function sourceTypeLabel(type: string): string {
  return SOURCE_TYPES.find((x) => x.value === type)?.label ?? type;
}

/** The fields each type takes (the server refuses the others). */
const FIELDS: Record<SourceType, (keyof Source)[]> = {
  technitium: ["url", "token", "tls_verify", "tls_ca"],
  unifi: ["url", "api_key", "username", "password", "site", "tls_verify", "tls_ca"],
  opnsense: ["url", "api_key", "api_secret", "dhcp", "tls_verify", "tls_ca"],
  mikrotik: ["url", "username", "password", "tls_verify", "tls_ca"],
  fritzbox: ["url", "username", "password", "tls_verify", "tls_ca"],
  lease_file: ["path", "format"],
};

const URL_PLACEHOLDER: Record<SourceType, string> = {
  technitium: "http://192.168.1.2:5380",
  unifi: "https://192.168.1.1",
  opnsense: "https://192.168.1.1",
  mikrotik: "https://192.168.88.1",
  fritzbox: "http://192.168.178.1:49000",
  lease_file: "",
};

/** The source without empty fields, defaults and fields its type doesn't take. */
function forType(s: Source): Source {
  const keep = new Set<string>(["name", "type", "enabled", "networks", "refresh_seconds", ...FIELDS[s.type]]);
  const out: Json = {};
  for (const [k, v] of Object.entries(s)) {
    if (!keep.has(k) || v === null || v === undefined || v === "") continue;
    if (Array.isArray(v) && v.length === 0) continue;
    if ((k === "enabled" || k === "tls_verify") && v === true) continue;
    out[k] = v;
  }
  return out as unknown as Source;
}

function TestOutcome({ r }: { r: TestResult }) {
  const { t } = useTranslation();
  if (!r.ok)
    return (
      <Alert color="red" title={t("Test failed")} data-testid="source-test-result">
        {r.error}
      </Alert>
    );
  return (
    <Alert color="green" title={t("{{n}} devices found", { n: r.count })} data-testid="source-test-result">
      {r.sample.length > 0 && (
        <Table fz="xs">
          <Table.Tbody>
            {r.sample.map((e) => (
              <Table.Tr key={e.ip}>
                <Table.Td ff="monospace">{e.ip}</Table.Td>
                <Table.Td ff="monospace">{e.mac ?? ""}</Table.Td>
                <Table.Td>{e.name ?? ""}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Alert>
  );
}

function SourceEditor({ initial, names, modify, onSave, onClose }: { initial: Source | null; names: string[]; modify: boolean; onSave: (s: Source) => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation();
  const [s, setS] = useState<Source>(initial ?? { name: "", type: "unifi" });
  const [saving, setSaving] = useState(false);
  const [result, setResult] = useState<TestResult | null>(null);
  const set = (patch: Partial<Source>) => setS({ ...s, ...patch });
  const has = (f: keyof Source) => FIELDS[s.type].includes(f);
  const text = (f: keyof Source, label: string, extra: { placeholder?: string; description?: string; required?: boolean } = {}) =>
    has(f) && <TextInput label={t(label)} {...extra} description={extra.description && t(extra.description)} disabled={!modify} value={(s[f] as string | null | undefined) ?? ""} onChange={(e) => set({ [f]: e.currentTarget.value || null })} />;
  const secret = (f: keyof Source, label: string, description?: string) =>
    has(f) && (
      <PasswordInput
        label={t(label)}
        description={s[f] === SECRET ? t("Saved; ******** keeps it, or type a new one") : description && t(description)}
        disabled={!modify}
        value={(s[f] as string | null | undefined) ?? ""}
        onChange={(e) => set({ [f]: e.currentTarget.value || null })}
      />
    );
  const duplicate = names.some((n) => n.toLowerCase() === s.name.trim().toLowerCase() && n.toLowerCase() !== (initial?.name ?? "").toLowerCase());
  const test = useMutation({
    mutationFn: () => unwrap(api.POST("/settings/client-sources/test", { body: { config: forType({ ...s, name: s.name.trim() }), source: initial?.name ?? null } })),
    onSuccess: setResult,
    onError: showError,
  });
  const https = (s.url ?? "").startsWith("https://");
  return (
    <Stack>
      <SimpleGrid cols={2}>
        <TextInput label={t("Name")} required disabled={!modify} error={duplicate ? t("Another source has this name") : undefined} value={s.name} onChange={(e) => set({ name: e.currentTarget.value })} />
        <Select label={t("Type")} disabled={!modify} allowDeselect={false} data={SOURCE_TYPES.map((x) => ({ value: x.value, label: t(x.label) }))} value={s.type} onChange={(v) => v && set({ type: v as SourceType })} />
      </SimpleGrid>
      <Text size="sm" c="dimmed">
        {t(SOURCE_TYPES.find((x) => x.value === s.type)?.help ?? "")}
      </Text>
      {initial && secretsReset(initial, s) && <Alert color="orange">{t("A different type, address (scheme, host or port) or certificate setting needs its secrets typed again.")}</Alert>}
      <Switch label={t("Enabled")} disabled={!modify} checked={s.enabled ?? true} onChange={(e) => set({ enabled: e.currentTarget.checked })} />
      {text("url", "Address", { placeholder: URL_PLACEHOLDER[s.type], required: true })}
      {s.type === "technitium" && secret("token", "API token")}
      {s.type === "unifi" && (
        <>
          {secret("api_key", "API key", "Or a username and password instead")}
          <SimpleGrid cols={2}>
            {text("username", "Username")}
            {secret("password", "Password")}
          </SimpleGrid>
          {text("site", "Site", { placeholder: "default" })}
        </>
      )}
      {s.type === "opnsense" && (
        <>
          <SimpleGrid cols={2}>
            {secret("api_key", "API key")}
            {secret("api_secret", "API secret")}
          </SimpleGrid>
          <Select
            label={t("DHCP server")}
            disabled={!modify}
            data={[
              { value: "auto", label: t("Whichever has leases") },
              { value: "kea", label: "Kea" },
              { value: "isc", label: "ISC" },
              { value: "dnsmasq", label: "Dnsmasq" },
            ]}
            placeholder={t("Whichever has leases")}
            clearable
            value={s.dhcp ?? null}
            onChange={(v) => set({ dhcp: (v as Source["dhcp"]) ?? null })}
          />
        </>
      )}
      {(s.type === "mikrotik" || s.type === "fritzbox") && (
        <SimpleGrid cols={2}>
          {text("username", "Username", s.type === "fritzbox" ? { description: "Optional with Allow access for applications" } : { required: true })}
          {secret("password", "Password")}
        </SimpleGrid>
      )}
      {s.type === "lease_file" && (
        <SimpleGrid cols={2}>
          {text("path", "File", { placeholder: "/var/lib/misc/dnsmasq.leases", required: true, description: "On this server; relative to the configuration file's folder" })}
          <Select
            label={t("Format")}
            disabled={!modify}
            data={[
              { value: "auto", label: t("Tell from the contents") },
              { value: "dnsmasq", label: "dnsmasq" },
              { value: "isc", label: "ISC dhcpd" },
              { value: "kea", label: "Kea (CSV)" },
            ]}
            placeholder={t("Tell from the contents")}
            clearable
            value={s.format ?? null}
            onChange={(v) => set({ format: (v as Source["format"]) ?? null })}
          />
        </SimpleGrid>
      )}
      {has("tls_verify") && https && (
        <SimpleGrid cols={2}>
          <Switch label={t("Check the certificate")} description={t("Off: any certificate is accepted (self-signed routers); prefer the router's certificate file")} disabled={!modify} checked={s.tls_verify ?? true} onChange={(e) => set({ tls_verify: e.currentTarget.checked, tls_ca: e.currentTarget.checked ? s.tls_ca : null })} />
          {(s.tls_verify ?? true) && text("tls_ca", "Router certificate (PEM file)", { placeholder: "/etc/netronym/router.pem", description: "Its CA, or its own self-signed certificate" })}
        </SimpleGrid>
      )}
      <SimpleGrid cols={2}>
        <ListInput label={t("Only these networks")} disabled={!modify} placeholder="192.168.1.0/24" value={s.networks ?? []} onChange={(v) => set({ networks: v })} />
        <NumberInput label={t("Read every (seconds)")} disabled={!modify} placeholder="300" min={30} max={86400} value={s.refresh_seconds ?? ""} onChange={(v) => set({ refresh_seconds: v === "" ? null : Number(v) })} />
      </SimpleGrid>
      {result && <TestOutcome r={result} />}
      <Group justify="space-between">
        <Button variant="light" loading={test.isPending} disabled={!modify || !s.name.trim()} onClick={() => test.mutate()}>
          {t("Test")}
        </Button>
        <Group>
          <Button variant="default" onClick={onClose}>
            {t("Cancel")}
          </Button>
          {modify && (
            <Button
              loading={saving}
              disabled={!s.name.trim() || duplicate}
              onClick={() => {
                setSaving(true);
                onSave(forType({ ...s, name: s.name.trim() }))
                  .then(onClose)
                  .catch(() => undefined)
                  .finally(() => setSaving(false));
              }}
            >
              {t("Save")}
            </Button>
          )}
        </Group>
      </Group>
    </Stack>
  );
}

const ago = (ms: number) => new Date(ms).toLocaleString();

export function ClientSourceSettings({ settings, modify, onSave }: { settings: Json; modify: boolean; onSave: (patch: Json) => Promise<unknown> }) {
  const { t } = useTranslation();
  const rc = (settings.runtime_clients ?? {}) as { mdns?: boolean; identify?: boolean; identify_signatures?: string | null; source?: Source[] };
  const sources = rc.source ?? [];
  const names = sources.map((s) => s.name);
  const [editing, setEditing] = useState<Source | null | undefined>(undefined);
  const status = useQuery({
    queryKey: ["client-sources-status"],
    queryFn: () => unwrap(api.GET("/settings/client-sources/status")),
    refetchInterval: 5000,
  });
  const [result, setResult] = useState<{ name: string; r: TestResult } | null>(null);
  const test = useMutation({
    mutationFn: (name: string) => unwrap(api.POST("/settings/client-sources/test", { body: { source: name } })).then((r) => ({ name, r })),
    onSuccess: setResult,
    onError: showError,
  });
  const saveSources = (list: Saved[]) => onSave({ runtime_clients: { source: list.length ? list : null } }).then(() => status.refetch());
  const mdns = status.data?.mdns;
  return (
    <Stack maw={900}>
      <Card withBorder>
        <Title order={5}>{t("mDNS")}</Title>
        <Switch
          mt="sm"
          label={t("Use the names devices announce over mDNS")}
          description={t("Phones, speakers, printers and NAS boxes announce names like Kitchen-HomePod.local. Netronym only listens (sharing port 5353 with avahi); it never sends. Needs to be on the same network (in a container: host networking).")}
          disabled={!modify}
          checked={rc.mdns ?? true}
          onChange={(e) => void onSave({ runtime_clients: { mdns: e.currentTarget.checked } }).catch(() => undefined)}
        />
        {mdns?.enabled && (
          <Text size="sm" c={mdns.error ? "red" : "dimmed"} mt="xs" data-testid="mdns-status">
            {mdns.listening ? t("Listening; {{n}} devices named", { n: mdns.names }) : mdns.error ? t("Not listening: {{error}}", { error: mdns.error }) : t("Starting")}
          </Text>
        )}
      </Card>
      <Card withBorder>
        <Title order={5}>{t("Device recognition")}</Title>
        <Switch
          mt="sm"
          label={t("Identify devices")}
          description={t("Guesses what each device is (a Roku player, a camera, a phone) from its MAC address vendor, the names it announces and the domains it asks for. Uses only data this server has; nothing is sent out. The guess is shown on the Clients page and never changes anything by itself.")}
          disabled={!modify}
          checked={rc.identify ?? true}
          onChange={(e) => void onSave({ runtime_clients: { identify: e.currentTarget.checked } }).catch(() => undefined)}
        />
        <TextInput
          mt="sm"
          key={rc.identify_signatures ?? ""}
          label={t("Local signatures file")}
          description={t("A TOML file of device signatures added to the shipped ones; one with the same id replaces it, enabled = false removes it. Leave empty for none.")}
          placeholder="/etc/netronym/devices.toml"
          disabled={!modify}
          defaultValue={rc.identify_signatures ?? ""}
          onBlur={(e) => {
            const v = e.currentTarget.value.trim();
            if (v !== (rc.identify_signatures ?? "")) void onSave({ runtime_clients: { identify_signatures: v || null } }).catch(() => undefined);
          }}
        />
      </Card>
      <Card withBorder>
        <Group justify="space-between" mb="sm">
          <div>
            <Title order={5}>{t("Routers and DHCP servers")}</Title>
            <Text size="sm" c="dimmed">
              {t("When another device hands out the addresses, its client list names devices and gives their MAC addresses, so clients identified by MAC address match. Names from the hosts files and this server's DHCP come first, then these sources in this order, then mDNS, then reverse DNS.")}
            </Text>
          </div>
          {modify && (
            <Button size="xs" onClick={() => setEditing(null)}>
              {t("Add a source")}
            </Button>
          )}
        </Group>
        {sources.length === 0 ? (
          <Text c="dimmed" size="sm">
            {t("No sources yet.")}
          </Text>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Name")}</Table.Th>
                <Table.Th>{t("Type")}</Table.Th>
                <Table.Th>{t("Status")}</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {sources.map((s) => {
                const st = status.data?.sources.find((x) => x.name === s.name);
                return (
                  <Table.Tr key={s.name} data-testid="client-source">
                    <Table.Td>
                      {s.name} {s.enabled === false && <Badge size="xs" color="gray">{t("off")}</Badge>}
                    </Table.Td>
                    <Table.Td>{t(sourceTypeLabel(s.type))}</Table.Td>
                    <Table.Td data-testid="client-source-status">
                      {s.enabled === false ? null : st?.error ? (
                        <Text size="sm" c="red">
                          {t("Failed: {{error}}", { error: st.error })}
                          {st.last_success_ms ? ` (${t("last read {{when}}", { when: ago(st.last_success_ms) })})` : ""}
                        </Text>
                      ) : st?.last_success_ms ? (
                        <Text size="sm">{t("{{n}} devices, read {{when}}", { n: st.entries, when: ago(st.last_success_ms) })}</Text>
                      ) : (
                        <Text size="sm" c="dimmed">
                          {t("Not read yet")}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4} justify="flex-end" wrap="nowrap">
                        {modify && (
                          <Button size="compact-xs" variant="subtle" loading={test.isPending && test.variables === s.name} onClick={() => test.mutate(s.name)}>
                            {t("Test")}
                          </Button>
                        )}
                        <Button size="compact-xs" variant="light" onClick={() => setEditing(s)}>
                          {t("Edit")}
                        </Button>
                        {modify && (
                          <Button size="compact-xs" variant="subtle" color="red" onClick={() => confirmDelete(s.name, () => void saveSources(sources.filter((x) => x.name !== s.name)).catch(() => undefined))}>
                            {t("Delete")}
                          </Button>
                        )}
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        )}
        {result && (
          <Stack mt="sm" gap={4}>
            <Text size="sm" fw={500}>
              {t("Test of {{name}}", { name: result.name })}
            </Text>
            <TestOutcome r={result.r} />
          </Stack>
        )}
        <Text size="xs" c="dimmed" mt="sm">
          {t("Secrets show as ******** and stay as they are unless replaced. Reference:")} <Code>[[runtime_clients.source]]</Code>
        </Text>
      </Card>
      <Modal opened={editing !== undefined} onClose={() => setEditing(undefined)} size="lg" title={editing ? t("Edit source {{name}}", { name: editing.name }) : t("Add a source")}>
        {editing !== undefined && (
          <SourceEditor
            key={editing?.name ?? "new"}
            initial={editing}
            names={names}
            modify={modify}
            onClose={() => setEditing(undefined)}
            onSave={(s) => saveSources(editing ? sources.map((x) => (x.name === editing.name ? { ...s, ...(s.name !== editing.name && { previous_name: editing.name }) } : x)) : [...sources, s])}
          />
        )}
      </Modal>
    </Stack>
  );
}
