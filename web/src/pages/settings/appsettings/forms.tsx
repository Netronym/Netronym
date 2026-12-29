// The settings forms of the apps with a `dnsApp.config`; each edits the models of `codec.ts`.
import { ActionIcon, Autocomplete, Button, Card, Checkbox, Group, NumberInput, PasswordInput, Select, SimpleGrid, Stack, Switch, Text, TextInput, Title } from "@mantine/core";
import { IconPlus, IconTrash } from "@tabler/icons-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ListInput } from "../../../components/ListInput";
import type { BlockList, CheckType, DnsblForm, EmailAlert, FailoverForm, GeoGroupsForm, HealthCheck, Maintenance, SplitHorizonForm, WebHook, ZoneAliasForm } from "./codec";

function patchAt<T>(list: T[], i: number, patch: Partial<T>): T[] {
  return list.map((x, j) => (j === i ? { ...x, ...patch } : x));
}

function Remove({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <ActionIcon variant="subtle" color="red" aria-label={label} onClick={onClick}>
      <IconTrash size={16} />
    </ActionIcon>
  );
}

function Add({ children, onClick }: { children: ReactNode; onClick: () => void }) {
  return (
    <Group>
      <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={onClick}>
        {children}
      </Button>
    </Group>
  );
}

function Section({ title, description, children }: { title: string; description?: string; children: ReactNode }) {
  return (
    <Stack gap="xs">
      <Title order={5}>{title}</Title>
      {description && (
        <Text size="xs" c="dimmed">
          {description}
        </Text>
      )}
      {children}
    </Stack>
  );
}

// ---- Failover

const num = (v: string | number, d: number) => (typeof v === "number" ? v : d);

export function FailoverSettings({ value: f, onChange }: { value: FailoverForm; onChange: (f: FailoverForm) => void }) {
  const { t } = useTranslation();
  const emailNames = f.emails.map((e) => e.name).filter(Boolean);
  const hookNames = f.hooks.map((h) => h.name).filter(Boolean);
  const setCheck = (i: number, p: Partial<HealthCheck>) => onChange({ ...f, checks: patchAt(f.checks, i, p) });
  const setEmail = (i: number, p: Partial<EmailAlert>) => onChange({ ...f, emails: patchAt(f.emails, i, p) });
  const setHook = (i: number, p: Partial<WebHook>) => onChange({ ...f, hooks: patchAt(f.hooks, i, p) });
  const setMaint = (i: number, p: Partial<Maintenance>) => onChange({ ...f, maintenance: patchAt(f.maintenance, i, p) });
  return (
    <Stack gap="lg">
      <Section title={t("Health checks")} description={t("What APP records of the Failover app test. A record names one of them.")}>
        {f.checks.map((c, i) => (
          <Card key={i} withBorder padding="sm">
            <Stack gap="xs">
              <Group justify="space-between" align="flex-end" wrap="nowrap">
                <SimpleGrid cols={{ base: 2, md: 4 }} style={{ flex: 1 }}>
                  <TextInput label={t("Name")} value={c.name} onChange={(e) => setCheck(i, { name: e.currentTarget.value })} />
                  <Select label={t("Type")} allowDeselect={false} data={["ping", "tcp", "http", "https"]} value={c.type} onChange={(v) => v && setCheck(i, { type: v as CheckType })} />
                  {c.type === "tcp" && <NumberInput label={t("Port")} min={1} max={65535} value={c.port} onChange={(v) => setCheck(i, { port: num(v, 80) })} />}
                  {(c.type === "http" || c.type === "https") && <TextInput label={t("URL")} placeholder={t("From the record")} value={c.url} onChange={(e) => setCheck(i, { url: e.currentTarget.value })} />}
                </SimpleGrid>
                <Remove label={t("Remove health check {{name}}", { name: c.name })} onClick={() => onChange({ ...f, checks: f.checks.filter((_, j) => j !== i) })} />
              </Group>
              <SimpleGrid cols={{ base: 2, md: 5 }}>
                <NumberInput label={t("Interval (s)")} min={1} value={c.interval} onChange={(v) => setCheck(i, { interval: num(v, 60) })} />
                <NumberInput label={t("Retries")} min={1} value={c.retries} onChange={(v) => setCheck(i, { retries: num(v, 3) })} />
                <NumberInput label={t("Timeout (s)")} min={1} value={c.timeout} onChange={(v) => setCheck(i, { timeout: num(v, 10) })} />
                <Select label={t("E-mail alert")} clearable data={emailNames} value={c.emailAlert || null} onChange={(v) => setCheck(i, { emailAlert: v ?? "" })} />
                <Select label={t("Web hook")} clearable data={hookNames} value={c.webHook || null} onChange={(v) => setCheck(i, { webHook: v ?? "" })} />
              </SimpleGrid>
            </Stack>
          </Card>
        ))}
        <Add onClick={() => onChange({ ...f, checks: [...f.checks, { raw: {}, name: "", type: "ping", interval: 60, retries: 3, timeout: 10, port: 80, url: "", emailAlert: "", webHook: "" }] })}>{t("Add a health check")}</Add>
      </Section>

      <Section title={t("E-mail alerts")} description={t("Sent when a check changes status. The password is kept as it is unless you replace it.")}>
        {f.emails.map((e, i) => (
          <Card key={i} withBorder padding="sm">
            <Stack gap="xs">
              <Group justify="space-between" align="flex-end" wrap="nowrap">
                <SimpleGrid cols={{ base: 1, md: 3 }} style={{ flex: 1 }}>
                  <TextInput label={t("Name")} value={e.name} onChange={(ev) => setEmail(i, { name: ev.currentTarget.value })} />
                  <TextInput label={t("SMTP server")} value={e.smtpServer} onChange={(ev) => setEmail(i, { smtpServer: ev.currentTarget.value })} />
                  <NumberInput label={t("SMTP port")} min={1} max={65535} value={e.smtpPort} onChange={(v) => setEmail(i, { smtpPort: num(v, 25) })} />
                </SimpleGrid>
                <Remove label={t("Remove e-mail alert {{name}}", { name: e.name })} onClick={() => onChange({ ...f, emails: f.emails.filter((_, j) => j !== i) })} />
              </Group>
              <Group>
                <Switch label={t("Enabled")} checked={e.enabled} onChange={(ev) => setEmail(i, { enabled: ev.currentTarget.checked })} />
                <Checkbox label={t("STARTTLS")} checked={e.startTls} onChange={(ev) => setEmail(i, { startTls: ev.currentTarget.checked })} />
                <Checkbox label={t("SMTP over TLS")} checked={e.smtpOverTls} onChange={(ev) => setEmail(i, { smtpOverTls: ev.currentTarget.checked })} />
              </Group>
              <SimpleGrid cols={{ base: 1, md: 2 }}>
                <TextInput label={t("User name")} autoComplete="off" value={e.username} onChange={(ev) => setEmail(i, { username: ev.currentTarget.value })} />
                <PasswordInput label={t("Password")} autoComplete="new-password" value={e.password} onChange={(ev) => setEmail(i, { password: ev.currentTarget.value })} />
                <TextInput label={t("From address")} value={e.mailFrom} onChange={(ev) => setEmail(i, { mailFrom: ev.currentTarget.value })} />
                <TextInput label={t("From name")} value={e.mailFromName} onChange={(ev) => setEmail(i, { mailFromName: ev.currentTarget.value })} />
              </SimpleGrid>
              <ListInput label={t("Send to")} placeholder="admin@example.com" value={e.alertTo} onChange={(alertTo) => setEmail(i, { alertTo })} />
            </Stack>
          </Card>
        ))}
        <Add onClick={() => onChange({ ...f, emails: [...f.emails, { raw: {}, name: "", enabled: true, alertTo: [], smtpServer: "", smtpPort: 25, startTls: false, smtpOverTls: false, username: "", password: "", mailFrom: "", mailFromName: "" }] })}>{t("Add an e-mail alert")}</Add>
      </Section>

      <Section title={t("Web hooks")} description={t("URLs called with the status of a check when it changes.")}>
        {f.hooks.map((h, i) => (
          <Card key={i} withBorder padding="sm">
            <Group align="flex-start" wrap="nowrap">
              <Stack gap="xs" style={{ flex: 1 }}>
                <Group align="flex-end">
                  <TextInput label={t("Name")} value={h.name} onChange={(ev) => setHook(i, { name: ev.currentTarget.value })} />
                  <Switch mb={8} label={t("Enabled")} checked={h.enabled} onChange={(ev) => setHook(i, { enabled: ev.currentTarget.checked })} />
                </Group>
                <ListInput label={t("URLs")} placeholder="https://hooks.example.com/dns" value={h.urls} onChange={(urls) => setHook(i, { urls })} />
              </Stack>
              <Remove label={t("Remove web hook {{name}}", { name: h.name })} onClick={() => onChange({ ...f, hooks: f.hooks.filter((_, j) => j !== i) })} />
            </Group>
          </Card>
        ))}
        <Add onClick={() => onChange({ ...f, hooks: [...f.hooks, { raw: {}, name: "", enabled: true, urls: [] }] })}>{t("Add a web hook")}</Add>
      </Section>

      <Section title={t("Under maintenance")} description={t("Servers in these networks are reported healthy while a row is switched on.")}>
        {f.maintenance.map((m, i) => (
          <Group key={i} align="flex-end" wrap="nowrap">
            <TextInput style={{ flex: 1 }} label={i === 0 ? t("Network") : undefined} aria-label={t("Network")} placeholder="192.0.2.0/24" value={m.network} onChange={(e) => setMaint(i, { network: e.currentTarget.value })} />
            <Switch mb={8} aria-label={t("Enabled")} checked={m.enabled} onChange={(e) => setMaint(i, { enabled: e.currentTarget.checked })} />
            <Remove label={t("Remove {{name}}", { name: m.network || t("network") })} onClick={() => onChange({ ...f, maintenance: f.maintenance.filter((_, j) => j !== i) })} />
          </Group>
        ))}
        <Add onClick={() => onChange({ ...f, maintenance: [...f.maintenance, { raw: {}, network: "", enabled: true, enabledKey: "enabled" }] })}>{t("Add a network")}</Add>
      </Section>
    </Stack>
  );
}

// ---- DNS Block List

export function DnsblSettings({ value: f, onChange, files }: { value: DnsblForm; onChange: (f: DnsblForm) => void; files: string[] }) {
  const { t } = useTranslation();
  const set = (i: number, p: Partial<BlockList>) => onChange({ ...f, lists: patchAt(f.lists, i, p) });
  return (
    <Stack gap="xs">
      <Text size="xs" c="dimmed">
        {t("The lists APP records of this app can use. Each list reads a file of the app's folder (upload it below).")}
      </Text>
      {f.lists.map((l, i) => (
        <Card key={i} withBorder padding="sm">
          <Group align="flex-start" wrap="nowrap">
            <Stack gap="xs" style={{ flex: 1 }}>
              <SimpleGrid cols={{ base: 2, md: 4 }}>
                <TextInput label={t("Name")} value={l.name} onChange={(e) => set(i, { name: e.currentTarget.value })} />
                <Select label={t("Type")} allowDeselect={false} data={[{ value: "ip", label: t("Addresses (ip)") }, { value: "domain", label: t("Domains (domain)") }]} value={l.type} onChange={(v) => v && set(i, { type: v as "ip" | "domain" })} />
                <TextInput label={t("A answer")} placeholder="127.0.0.2" value={l.responseA} onChange={(e) => set(i, { responseA: e.currentTarget.value })} />
                <Switch mt={26} label={t("Enabled")} checked={l.enabled} onChange={(e) => set(i, { enabled: e.currentTarget.checked })} />
              </SimpleGrid>
              <SimpleGrid cols={{ base: 1, md: 2 }}>
                <TextInput label={t("TXT answer")} description={l.type === "ip" ? t("{ip} is replaced by the address") : t("{domain} is replaced by the domain")} value={l.responseTXT} onChange={(e) => set(i, { responseTXT: e.currentTarget.value })} />
                <Autocomplete label={t("List file")} placeholder="blocklist.txt" data={files} value={l.blockListFile} onChange={(v) => set(i, { blockListFile: v })} />
              </SimpleGrid>
            </Stack>
            <Remove label={t("Remove list {{name}}", { name: l.name })} onClick={() => onChange({ ...f, lists: f.lists.filter((_, j) => j !== i) })} />
          </Group>
        </Card>
      ))}
      <Add onClick={() => onChange({ ...f, lists: [...f.lists, { raw: {}, name: "", type: "ip", enabled: true, responseA: "127.0.0.2", responseTXT: "", blockListFile: "" }] })}>{t("Add a list")}</Add>
    </Stack>
  );
}

// ---- Geo groups

export function GeoGroupsSettings({ value: f, onChange, continent }: { value: GeoGroupsForm; onChange: (f: GeoGroupsForm) => void; continent: boolean }) {
  const { t } = useTranslation();
  return (
    <Stack gap="xs">
      <Text size="xs" c="dimmed">
        {continent ? t("Groups of continent codes (AF AN AS EU NA OC SA) and AS numbers; a record's row can name a group.") : t("Groups of country codes (two letters) and AS numbers; a record's row can name a group.")}
      </Text>
      {f.groups.map((g, i) => (
        <Group key={i} align="flex-start" wrap="nowrap">
          <TextInput w={180} label={i === 0 ? t("Group") : undefined} aria-label={t("Group")} placeholder="europe" value={g.name} onChange={(e) => onChange({ ...f, groups: patchAt(f.groups, i, { name: e.currentTarget.value }) })} />
          <div style={{ flex: 1 }}>
            <ListInput label={i === 0 ? t("Members") : t("Members of {{name}}", { name: g.name || t("the group") })} placeholder={continent ? "EU, AS1234" : "FR, DE, AS1234"} value={g.members} onChange={(members) => onChange({ ...f, groups: patchAt(f.groups, i, { members }) })} />
          </div>
          <Remove label={t("Remove group {{name}}", { name: g.name })} onClick={() => onChange({ ...f, groups: f.groups.filter((_, j) => j !== i) })} />
        </Group>
      ))}
      <Add onClick={() => onChange({ ...f, groups: [...f.groups, { name: "", members: [] }] })}>{t("Add a group")}</Add>
    </Stack>
  );
}

// ---- Zone Alias

export function ZoneAliasSettings({ value: f, onChange }: { value: ZoneAliasForm; onChange: (f: ZoneAliasForm) => void }) {
  const { t } = useTranslation();
  return (
    <Stack gap="xs">
      <Switch label={t("Answer for the aliases")} description={t("Names under an alias get the answers of the zone it stands for, renamed. Nothing is aliased until you add a zone.")} checked={f.enabled} onChange={(e) => onChange({ ...f, enabled: e.currentTarget.checked })} />
      {f.rows.map((r, i) => (
        <Group key={i} align="flex-start" wrap="nowrap">
          <TextInput w={220} label={i === 0 ? t("Zone") : undefined} aria-label={t("Zone")} placeholder="example.com" value={r.zone} onChange={(e) => onChange({ ...f, rows: patchAt(f.rows, i, { zone: e.currentTarget.value }) })} />
          <div style={{ flex: 1 }}>
            <ListInput label={i === 0 ? t("Aliases") : t("Aliases of {{name}}", { name: r.zone || t("the zone") })} placeholder="example.net, example.org" value={r.aliases} onChange={(aliases) => onChange({ ...f, rows: patchAt(f.rows, i, { aliases }) })} />
          </div>
          <Remove label={t("Remove zone {{name}}", { name: r.zone })} onClick={() => onChange({ ...f, rows: f.rows.filter((_, j) => j !== i) })} />
        </Group>
      ))}
      <Add onClick={() => onChange({ ...f, rows: [...f.rows, { zone: "", aliases: [] }] })}>{t("Add a zone")}</Add>
    </Stack>
  );
}

// ---- Split Horizon

export function SplitHorizonSettings({ value: f, onChange }: { value: SplitHorizonForm; onChange: (f: SplitHorizonForm) => void }) {
  const { t } = useTranslation();
  return (
    <Stack gap="xs">
      <Text size="xs" c="dimmed">
        {t("Named networks that existing APP records can use as rows. public and private are built in.")}
      </Text>
      {f.networks.map((n, i) => (
        <Group key={i} align="flex-start" wrap="nowrap">
          <TextInput w={180} label={i === 0 ? t("Name") : undefined} aria-label={t("Name")} placeholder="lab" value={n.name} onChange={(e) => onChange({ ...f, networks: patchAt(f.networks, i, { name: e.currentTarget.value }) })} />
          <div style={{ flex: 1 }}>
            <ListInput label={i === 0 ? t("Networks") : t("Networks of {{name}}", { name: n.name || t("the network") })} placeholder="172.16.1.0/24, 172.16.2.1" value={n.networks} onChange={(networks) => onChange({ ...f, networks: patchAt(f.networks, i, { networks }) })} />
          </div>
          <Remove label={t("Remove network {{name}}", { name: n.name })} onClick={() => onChange({ ...f, networks: f.networks.filter((_, j) => j !== i) })} />
        </Group>
      ))}
      <Add onClick={() => onChange({ ...f, networks: [...f.networks, { name: "", networks: [] }] })}>{t("Add a network")}</Add>
      <Switch label={t("Address translation")} description={t("1:1 translation of A/AAAA answers (and the matching reverse lookups). Translation groups and maps: edit as raw JSON.")} checked={f.enableAddressTranslation} onChange={(e) => onChange({ ...f, enableAddressTranslation: e.currentTarget.checked })} />
    </Stack>
  );
}
