// One form per APP record class. Each edits the values of `codec.ts` and reports them whole.
import { ActionIcon, Autocomplete, Button, Card, Checkbox, Code, Group, NumberInput, Stack, Switch, TagsInput, Text, TextInput } from "@mantine/core";
import { IconArrowDown, IconArrowUp, IconPlus, IconTrash } from "@tabler/icons-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ListInput } from "../../../components/ListInput";
import type { AutoPtr, Dnsbl, FailoverAddress, FailoverCname, FormValues, GeoAddress, GeoCname, GeoDistance, NoData, Row, Weighted, WildIp, WrrAddress, WrrCname } from "./codec";
import type { FormId, RecordKind } from "./registry";

/** Names the forms offer, from the apps' configurations. */
export interface Suggestions {
  /** Failover health checks and their types. */
  healthChecks: { name: string; type: string }[];
  /** DNS block list names. */
  blockLists: string[];
  /** Geo group names. */
  groups: string[];
  /** Split Horizon network names. */
  networks: string[];
}

export interface FormProps<T> {
  value: T;
  onChange: (v: T) => void;
  kind: RecordKind;
  suggestions: Suggestions;
}

const CONTINENTS = ["AF", "AN", "AS", "EU", "NA", "OC", "SA"];

function patchAt<T>(list: T[], i: number, patch: Partial<T>): T[] {
  return list.map((x, j) => (j === i ? { ...x, ...patch } : x));
}

function move<T>(list: T[], i: number, by: number): T[] {
  const out = [...list];
  const j = i + by;
  if (j < 0 || j >= out.length) return out;
  [out[i], out[j]] = [out[j], out[i]];
  return out;
}

function Remove({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <ActionIcon variant="subtle" color="red" aria-label={label} onClick={onClick}>
      <IconTrash size={16} />
    </ActionIcon>
  );
}

function Help({ children }: { children: ReactNode }) {
  return (
    <Text size="xs" c="dimmed">
      {children}
    </Text>
  );
}

// ---- Weighted round robin

function WeightedRows({ rows, onChange, targetLabel, targetPlaceholder, addLabel }: { rows: Weighted[]; onChange: (r: Weighted[]) => void; targetLabel: string; targetPlaceholder: string; addLabel: string }) {
  const { t } = useTranslation();
  return (
    <Stack gap="xs">
      {rows.map((w, i) => (
        <Group key={i} gap="xs" align="flex-end" wrap="nowrap">
          <TextInput style={{ flex: 1 }} label={i === 0 ? targetLabel : undefined} aria-label={targetLabel} placeholder={targetPlaceholder} value={w.target} onChange={(e) => onChange(patchAt(rows, i, { target: e.currentTarget.value }))} />
          <NumberInput w={90} label={i === 0 ? t("Weight") : undefined} aria-label={t("Weight")} min={0} allowDecimal={false} value={w.weight} onChange={(v) => onChange(patchAt(rows, i, { weight: typeof v === "number" ? v : 0 }))} />
          <Switch mb={8} aria-label={t("Enabled")} checked={w.enabled} onChange={(e) => onChange(patchAt(rows, i, { enabled: e.currentTarget.checked }))} />
          <Remove label={t("Remove {{what}}", { what: w.target || targetLabel })} onClick={() => onChange(rows.filter((_, j) => j !== i))} />
        </Group>
      ))}
      <Group>
        <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => onChange([...rows, { target: "", weight: 1, enabled: true, extra: {} }])}>
          {addLabel}
        </Button>
      </Group>
    </Stack>
  );
}

export function WrrAddressForm({ value, onChange }: FormProps<WrrAddress>) {
  const { t } = useTranslation();
  return (
    <Stack>
      <Help>{t("Each query gets one address, chosen at random in proportion to the weights. A weight of 0 or a switched-off row is skipped.")}</Help>
      <WeightedRows rows={value.ipv4} onChange={(ipv4) => onChange({ ...value, ipv4 })} targetLabel={t("IPv4 address")} targetPlaceholder="192.0.2.10" addLabel={t("Add an IPv4 address")} />
      <WeightedRows rows={value.ipv6} onChange={(ipv6) => onChange({ ...value, ipv6 })} targetLabel={t("IPv6 address")} targetPlaceholder="2001:db8::10" addLabel={t("Add an IPv6 address")} />
    </Stack>
  );
}

export function WrrCnameForm({ value, onChange }: FormProps<WrrCname>) {
  const { t } = useTranslation();
  return (
    <Stack>
      <Help>{t("Each query is answered with one of the names, chosen at random in proportion to the weights. At the zone apex the answer is an ANAME.")}</Help>
      <WeightedRows rows={value.cnames} onChange={(cnames) => onChange({ ...value, cnames })} targetLabel={t("Domain")} targetPlaceholder="api.example.com" addLabel={t("Add a domain")} />
    </Stack>
  );
}

// ---- Failover

function HealthCheckFields<T extends { healthCheck: string; healthCheckUrl: string; allowTxtStatus: boolean }>({ value, onChange, suggestions }: { value: T; onChange: (v: T) => void; suggestions: Suggestions }) {
  const { t } = useTranslation();
  const known = suggestions.healthChecks.find((c) => c.name === value.healthCheck);
  const web = known ? known.type === "http" || known.type === "https" : /^https?$/i.test(value.healthCheck);
  return (
    <>
      <Autocomplete
        label={t("Health check")}
        description={t("A check from Settings → Record types → Failover")}
        required
        data={suggestions.healthChecks.map((c) => c.name)}
        value={value.healthCheck}
        onChange={(v) => onChange({ ...value, healthCheck: v })}
      />
      {(web || value.healthCheckUrl !== "") && (
        <TextInput label={t("URL")} description={t("For checks of type http or https without a URL of their own")} placeholder="https://www.example.com/" value={value.healthCheckUrl} onChange={(e) => onChange({ ...value, healthCheckUrl: e.currentTarget.value })} />
      )}
      <Checkbox label={t("Answer TXT queries with health status")} checked={value.allowTxtStatus} onChange={(e) => onChange({ ...value, allowTxtStatus: e.currentTarget.checked })} />
    </>
  );
}

export function FailoverAddressForm({ value, onChange, suggestions }: FormProps<FailoverAddress>) {
  const { t } = useTranslation();
  return (
    <Stack>
      <Help>{t("Answers with the primary addresses while one is healthy, else the secondary ones, else the server down addresses.")}</Help>
      <ListInput label={t("Primary addresses")} placeholder="192.0.2.1, 2001:db8::1" value={value.primary} onChange={(primary) => onChange({ ...value, primary })} />
      <ListInput label={t("Secondary addresses")} placeholder="192.0.2.2" value={value.secondary} onChange={(secondary) => onChange({ ...value, secondary })} />
      <ListInput label={t("Server down addresses")} description={t("Optional: what to answer when none is healthy")} placeholder="192.0.2.3" value={value.serverDown} onChange={(serverDown) => onChange({ ...value, serverDown })} />
      <HealthCheckFields value={value} onChange={onChange} suggestions={suggestions} />
    </Stack>
  );
}

export function FailoverCnameForm({ value, onChange, suggestions }: FormProps<FailoverCname>) {
  const { t } = useTranslation();
  return (
    <Stack>
      <Help>{t("Answers with the primary name while it is healthy, else the first healthy secondary name, else the server down name.")}</Help>
      <TextInput label={t("Primary domain")} placeholder="in.example.org" value={value.primary} onChange={(e) => onChange({ ...value, primary: e.currentTarget.value })} />
      <ListInput label={t("Secondary domains")} placeholder="sg.example.org" value={value.secondary} onChange={(secondary) => onChange({ ...value, secondary })} />
      <TextInput label={t("Server down domain")} description={t("Optional: what to answer when none is healthy")} placeholder="status.example.org" value={value.serverDown} onChange={(e) => onChange({ ...value, serverDown: e.currentTarget.value })} />
      <HealthCheckFields value={value} onChange={onChange} suggestions={suggestions} />
    </Stack>
  );
}

// ---- Rows keyed by name (Geo, Split Horizon)

function KeyRows<V>({
  rows,
  onChange,
  keyLabel,
  keyData,
  keyPlaceholder,
  empty,
  addLabel,
  ordered,
  value,
}: {
  rows: Row<V>[];
  onChange: (r: Row<V>[]) => void;
  keyLabel: string;
  keyData: string[];
  keyPlaceholder?: string;
  empty: V;
  addLabel: string;
  /** The order of the rows decides (Split Horizon). */
  ordered?: boolean;
  value: (row: Row<V>, set: (v: V) => void) => ReactNode;
}) {
  const { t } = useTranslation();
  const duplicate = (key: string) => key.trim() !== "" && rows.filter((r) => r.key.trim() === key.trim()).length > 1;
  return (
    <Stack gap="xs">
      {rows.map((r, i) => (
        <Group key={i} gap="xs" align="flex-start" wrap="nowrap">
          <Autocomplete
            w={200}
            label={keyLabel}
            placeholder={keyPlaceholder}
            data={keyData.filter((k) => k === r.key || !rows.some((x) => x.key === k))}
            value={r.key}
            error={duplicate(r.key) ? t("Listed twice") : undefined}
            onChange={(key) => onChange(patchAt(rows, i, { key }))}
          />
          <div style={{ flex: 1 }}>{value(r, (v) => onChange(patchAt(rows, i, { value: v })))}</div>
          <Stack gap={0} mt={24}>
            {ordered && (
              <Group gap={0} wrap="nowrap">
                <ActionIcon variant="subtle" aria-label={t("Move {{what}} up", { what: r.key || keyLabel })} disabled={i === 0} onClick={() => onChange(move(rows, i, -1))}>
                  <IconArrowUp size={16} />
                </ActionIcon>
                <ActionIcon variant="subtle" aria-label={t("Move {{what}} down", { what: r.key || keyLabel })} disabled={i === rows.length - 1} onClick={() => onChange(move(rows, i, 1))}>
                  <IconArrowDown size={16} />
                </ActionIcon>
              </Group>
            )}
            <Remove label={t("Remove {{what}}", { what: r.key || keyLabel })} onClick={() => onChange(rows.filter((_, j) => j !== i))} />
          </Stack>
        </Group>
      ))}
      <Group>
        <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => onChange([...rows, { key: "", value: empty }])}>
          {addLabel}
        </Button>
      </Group>
    </Stack>
  );
}

function geoKeys(kind: RecordKind, s: Suggestions): string[] {
  return [...(kind.app === "Geo Continent" ? CONTINENTS : []), ...s.groups, "default"];
}

export function GeoAddressForm({ value, onChange, kind, suggestions }: FormProps<GeoAddress>) {
  const { t } = useTranslation();
  const continent = kind.app === "Geo Continent";
  return (
    <Stack>
      <Help>
        {continent ? t("The first matching row answers: an AS number, else the client's continent code (AF AN AS EU NA OC SA), else default.") : t("The first matching row answers: an AS number, else the client's country code, else default.")}{" "}
        {t("Two-letter code, AS1234, a group from Settings → Record types, or default")}
      </Help>
      <KeyRows
        rows={value.rows}
        onChange={(rows) => onChange({ rows })}
        keyLabel={t("Where from")}
        keyData={geoKeys(kind, suggestions)}
        keyPlaceholder={continent ? "EU" : "GB"}
        empty={[]}
        addLabel={t("Add a row")}
        value={(r, set) => <ListInput label={t("Addresses")} placeholder="192.0.2.1, 2001:db8::1" value={r.value} onChange={set} />}
      />
    </Stack>
  );
}

export function GeoCnameForm({ value, onChange, kind, suggestions }: FormProps<GeoCname>) {
  const { t } = useTranslation();
  const continent = kind.app === "Geo Continent";
  return (
    <Stack>
      <Help>
        {t("Two-letter code, AS1234, a group from Settings → Record types, or default")}{". "}
        {continent ? t("{ContinentCode} in a domain is replaced by the client's continent code.") : t("{CountryCode} in a domain is replaced by the client's country code.")}
      </Help>
      <KeyRows
        rows={value.rows}
        onChange={(rows) => onChange({ rows })}
        keyLabel={t("Where from")}
        keyData={geoKeys(kind, suggestions)}
        keyPlaceholder={continent ? "EU" : "GB"}
        empty=""
        addLabel={t("Add a row")}
        value={(r, set) => <TextInput label={t("Domain")} placeholder={continent ? "{ContinentCode}.example.com" : "{CountryCode}.example.com"} value={r.value} onChange={(e) => set(e.currentTarget.value)} />}
      />
    </Stack>
  );
}

// ---- Geo distance

export function GeoDistanceForm({ value, onChange, kind }: FormProps<GeoDistance>) {
  const { t } = useTranslation();
  const cname = kind.classPath.endsWith("CNAME");
  const sites = value.sites;
  const set = (i: number, patch: Partial<GeoDistance["sites"][number]>) => onChange({ sites: patchAt(sites, i, patch) });
  return (
    <Stack>
      <Help>{t("Answers with the entry of the server closest to the client. Give each server's coordinates in decimal degrees, e.g. 51.50853 and -0.12574.")}</Help>
      {sites.map((s, i) => (
        <Card key={i} withBorder padding="xs">
          <Stack gap="xs">
            <Group gap="xs" align="flex-end" wrap="nowrap">
              <TextInput style={{ flex: 1 }} label={t("Name")} placeholder="server1-london" value={s.name} onChange={(e) => set(i, { name: e.currentTarget.value })} />
              <TextInput w={120} label={t("Latitude")} placeholder="51.50853" value={s.lat} onChange={(e) => set(i, { lat: e.currentTarget.value })} />
              <TextInput w={120} label={t("Longitude")} placeholder="-0.12574" value={s.long} onChange={(e) => set(i, { long: e.currentTarget.value })} />
              <Remove label={t("Remove {{what}}", { what: s.name || t("server") })} onClick={() => onChange({ sites: sites.filter((_, j) => j !== i) })} />
            </Group>
            {cname ? (
              <TextInput label={t("Domain")} placeholder="london.example.com" value={s.cname} onChange={(e) => set(i, { cname: e.currentTarget.value })} />
            ) : (
              <ListInput label={t("Addresses")} placeholder="192.0.2.1, 2001:db8::1" value={s.addresses} onChange={(addresses) => set(i, { addresses })} />
            )}
          </Stack>
        </Card>
      ))}
      <Group>
        <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => onChange({ sites: [...sites, { name: "", lat: "", long: "", addresses: [], cname: "", extra: {} }] })}>
          {t("Add a server")}
        </Button>
      </Group>
    </Stack>
  );
}

// ---- Small ones

export function WildIpForm({ value, onChange }: FormProps<WildIp>) {
  const { t } = useTranslation();
  return (
    <Stack>
      <Help>
        {t("Answers a.192-0-2-1.<name> with 192.0.2.1; add the record as a wildcard (*)")} · {t("IPv6 addresses use dashes (2001-db8--1) or 32 hexadecimal digits.")}
      </Help>
      <ListInput label={t("Allowed networks")} description={value.emptyList && value.allowedNetworks.length === 0 ? t("The record's data has an empty list: no address is answered. Add a network, or use Raw JSON to remove the list.") : t("Only addresses in these networks are answered; empty: any")} placeholder="192.168.0.0/16, 10.0.0.0/8" value={value.allowedNetworks} onChange={(allowedNetworks) => onChange({ ...value, allowedNetworks })} />
    </Stack>
  );
}

export function NoDataForm({ value, onChange }: FormProps<NoData>) {
  const { t } = useTranslation();
  return (
    <Stack>
      <Help>{t("Queries for these types get an empty answer (NODATA) instead of the zone's answer.")}</Help>
      <TagsInput label={t("Blocked types")} placeholder="A, AAAA, ANY" value={value.blockedTypes} onChange={(blockedTypes) => onChange({ ...value, blockedTypes: blockedTypes.map((x) => x.toUpperCase()) })} splitChars={[",", " "]} />
    </Stack>
  );
}

export function DnsblForm({ value, onChange, suggestions }: FormProps<Dnsbl>) {
  const { t } = useTranslation();
  return (
    <Stack>
      <Help>{t("Put the record at e.g. `dnsbl`; queries look like 2.0.0.127.dnsbl.<zone>")}</Help>
      <TagsInput label={t("Block lists")} description={t("Names of the lists in Settings → Record types → DNS Block List")} data={suggestions.blockLists} value={value.lists} onChange={(lists) => onChange({ ...value, lists })} />
    </Stack>
  );
}

export function AutoPtrForm({ value, onChange }: FormProps<AutoPtr>) {
  const { t } = useTranslation();
  const preview = `${value.prefix}${["192", "0", "2", "7"].join(value.ipSeparator)}${value.suffix}`;
  return (
    <Stack>
      <Group grow align="flex-start">
        <TextInput label={t("Prefix")} value={value.prefix} onChange={(e) => onChange({ ...value, prefix: e.currentTarget.value })} />
        <TextInput label={t("Suffix")} placeholder=".example.com" value={value.suffix} onChange={(e) => onChange({ ...value, suffix: e.currentTarget.value })} />
        <TextInput label={t("Address separator")} value={value.ipSeparator} onChange={(e) => onChange({ ...value, ipSeparator: e.currentTarget.value })} />
      </Group>
      <Text size="sm">
        {t("PTR queries for 192.0.2.7 answer")} <Code>{preview}</Code>
      </Text>
    </Stack>
  );
}

export function WimdForm() {
  const { t } = useTranslation();
  return <Help>{t("Answers with the address the client queries from: A for an IPv4 client, AAAA for an IPv6 client, TXT for both. It needs no settings.")}</Help>;
}

type Component<K extends FormId> = (p: FormProps<FormValues[K]>) => ReactNode;

export const FORMS: { [K in FormId]: Component<K> } = {
  wimd: WimdForm,
  "wrr-address": WrrAddressForm,
  "wrr-cname": WrrCnameForm,
  "failover-address": FailoverAddressForm,
  "failover-cname": FailoverCnameForm,
  "geo-address": GeoAddressForm,
  "geo-cname": GeoCnameForm,
  "geo-distance-address": GeoDistanceForm,
  "geo-distance-cname": GeoDistanceForm,
  wildip: WildIpForm,
  nodata: NoDataForm,
  dnsbl: DnsblForm,
  "sh-address": ShAddressForm,
  "sh-cname": ShCnameForm,
  autoptr: AutoPtrForm,
};

// ---- Split Horizon (retired)

export function ShAddressForm({ value, onChange, suggestions }: FormProps<GeoAddress>) {
  const { t } = useTranslation();
  return (
    <Stack>
      <Help>{t("The first row whose network contains the client answers, in this order; a CIDR row beats a named network by its length. public and private are built in.")}</Help>
      <KeyRows
        ordered
        rows={value.rows}
        onChange={(rows) => onChange({ rows })}
        keyLabel={t("Network")}
        keyData={["public", "private", ...suggestions.networks]}
        keyPlaceholder="private"
        empty={[]}
        addLabel={t("Add a row")}
        value={(r, set) => <ListInput label={t("Addresses")} placeholder="192.0.2.1, 2001:db8::1" value={r.value} onChange={set} />}
      />
    </Stack>
  );
}

export function ShCnameForm({ value, onChange, suggestions }: FormProps<GeoCname>) {
  const { t } = useTranslation();
  return (
    <Stack>
      <Help>{t("The first row whose network contains the client answers, in this order; a CIDR row beats a named network by its length. public and private are built in.")}</Help>
      <KeyRows
        ordered
        rows={value.rows}
        onChange={(rows) => onChange({ rows })}
        keyLabel={t("Network")}
        keyData={["public", "private", ...suggestions.networks]}
        keyPlaceholder="private"
        empty=""
        addLabel={t("Add a row")}
        value={(r, set) => <TextInput label={t("Domain")} placeholder="api.example.com" value={r.value} onChange={(e) => set(e.currentTarget.value)} />}
      />
    </Stack>
  );
}
