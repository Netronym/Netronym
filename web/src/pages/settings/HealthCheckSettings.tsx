// Settings → Health checks: what Failover records test, and the networks under maintenance
// (`[health_checks]` in netronym.toml, through GET/PATCH /settings).
import { ActionIcon, Anchor, Button, Card, Group, NumberInput, Select, Stack, Switch, Table, Text, TextInput, Title } from "@mantine/core";
import { IconPlus, IconTrash } from "@tabler/icons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

type Json = Record<string, unknown>;
type CheckType = "ping" | "tcp" | "http" | "https";

interface Check {
  /** The name the check had when loaded (a renamed check keeps its URL's secrets). */
  was: string | null;
  name: string;
  type: CheckType;
  interval: number;
  retries: number;
  timeout: number;
  port: number;
  url: string;
  alerts: boolean;
}

interface Maintenance {
  network: string;
  enabled: boolean;
}

const SECRET = "********";

/** The checks in use while the settings have none of their own (default_checks on the server). */
const BUILT_IN: Omit<Check, "was">[] = [
  { name: "ping", type: "ping", interval: 60, retries: 3, timeout: 10, port: 80, url: "", alerts: true },
  { name: "tcp80", type: "tcp", interval: 60, retries: 3, timeout: 10, port: 80, url: "", alerts: true },
  { name: "tcp443", type: "tcp", interval: 60, retries: 3, timeout: 10, port: 443, url: "", alerts: true },
  { name: "http", type: "http", interval: 60, retries: 3, timeout: 10, port: 80, url: "", alerts: true },
  { name: "https", type: "https", interval: 60, retries: 3, timeout: 10, port: 80, url: "", alerts: true },
];

function fromJson(o: Json, loaded: boolean): Check {
  const num = (v: unknown, d: number) => (typeof v === "number" ? v : d);
  const name = String(o.name ?? "");
  return {
    was: loaded ? name : null,
    name,
    type: (["ping", "tcp", "http", "https"].includes(String(o.type)) ? o.type : "tcp") as CheckType,
    interval: num(o.interval, 60),
    retries: num(o.retries, 3),
    timeout: num(o.timeout, 10),
    port: num(o.port, 80),
    url: typeof o.url === "string" ? o.url : "",
    alerts: o.alerts !== false,
  };
}

/** The check as the settings keep it: defaults left out. */
export function checkJson(c: Check): Json {
  const out: Json = { name: c.name.trim(), type: c.type, interval: c.interval, retries: c.retries, timeout: c.timeout };
  if (c.type === "tcp") out.port = c.port;
  if ((c.type === "http" || c.type === "https") && c.url.trim()) out.url = c.url.trim();
  if (!c.alerts) out.alerts = false;
  if (c.was !== null && c.was !== c.name.trim()) out.previous_name = c.was;
  return out;
}

export function HealthCheckSettings({ settings, modify, onSave }: { settings: Json; modify: boolean; onSave: (patch: Json) => Promise<unknown> }) {
  const { t } = useTranslation();
  const h = (settings.health_checks ?? {}) as { check?: Json[]; maintenance?: Json[] };
  const custom = h.check !== undefined;
  const [checks, setChecks] = useState<Check[]>(() => (h.check ?? BUILT_IN).map((c) => fromJson(c as Json, custom)));
  const [maintenance, setMaintenance] = useState<Maintenance[]>(() => (h.maintenance ?? []).map((m) => ({ network: String(m.network ?? ""), enabled: m.enabled !== false })));
  const [saving, setSaving] = useState(false);
  const setCheck = (i: number, p: Partial<Check>) => setChecks(checks.map((c, j) => (j === i ? { ...c, ...p } : c)));
  const names = checks.map((c) => c.name.trim().toLowerCase());
  const invalid = checks.some((c, i) => !c.name.trim() || names.indexOf(c.name.trim().toLowerCase()) !== i) || maintenance.some((m) => !m.network.trim());
  const save = () => {
    setSaving(true);
    onSave({
      health_checks: {
        check: checks.map(checkJson),
        maintenance: maintenance.length ? maintenance.map((m) => ({ network: m.network.trim(), ...(m.enabled ? {} : { enabled: false }) })) : null,
      },
    })
      .then(() => setChecks((cs) => cs.map((c) => ({ ...c, was: c.name.trim(), name: c.name.trim() }))))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };
  return (
    <Stack maw={1000}>
      <Text size="sm" c="dimmed">
        {t("The checks Failover records can name. When a check with alerts on fails or passes again, the notification events “A health check failed” and “A health check passed again” are sent; choose their channels under")}{" "}
        <Anchor component={Link} to="/settings?tab=notifications">
          {t("Settings → Notifications")}
        </Anchor>
        .
      </Text>
      {!custom && (
        <Text size="sm" c="yellow" data-testid="health-checks-built-in">
          {t("Built-in checks (ping, tcp80, tcp443, http, https) are in use until you save.")}
        </Text>
      )}
      <Card withBorder padding="sm">
        <Table.ScrollContainer minWidth={900}>
          <Table verticalSpacing={4}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Name")}</Table.Th>
                <Table.Th>{t("Type")}</Table.Th>
                <Table.Th>{t("Interval (s)")}</Table.Th>
                <Table.Th>{t("Retries")}</Table.Th>
                <Table.Th>{t("Timeout (s)")}</Table.Th>
                <Table.Th>{t("Port")}</Table.Th>
                <Table.Th>{t("URL")}</Table.Th>
                <Table.Th>{t("Alerts")}</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {checks.map((c, i) => (
                <Table.Tr key={i}>
                  <Table.Td>
                    <TextInput aria-label={t("Name")} w={130} disabled={!modify} value={c.name} error={c.name.trim() && names.indexOf(c.name.trim().toLowerCase()) !== i ? t("Listed twice") : undefined} onChange={(e) => setCheck(i, { name: e.currentTarget.value })} />
                  </Table.Td>
                  <Table.Td>
                    <Select aria-label={t("Type")} w={95} allowDeselect={false} disabled={!modify} data={["ping", "tcp", "http", "https"]} value={c.type} onChange={(v) => v && setCheck(i, { type: v as CheckType })} />
                  </Table.Td>
                  <Table.Td>
                    <NumberInput aria-label={t("Interval (s)")} w={80} min={1} allowDecimal={false} disabled={!modify} value={c.interval} onChange={(v) => setCheck(i, { interval: typeof v === "number" ? v : 60 })} />
                  </Table.Td>
                  <Table.Td>
                    <NumberInput aria-label={t("Retries")} w={70} min={1} allowDecimal={false} disabled={!modify} value={c.retries} onChange={(v) => setCheck(i, { retries: typeof v === "number" ? v : 3 })} />
                  </Table.Td>
                  <Table.Td>
                    <NumberInput aria-label={t("Timeout (s)")} w={80} min={1} allowDecimal={false} disabled={!modify} value={c.timeout} onChange={(v) => setCheck(i, { timeout: typeof v === "number" ? v : 10 })} />
                  </Table.Td>
                  <Table.Td>
                    {c.type === "tcp" && <NumberInput aria-label={t("Port")} w={90} min={1} max={65535} allowDecimal={false} disabled={!modify} value={c.port} onChange={(v) => setCheck(i, { port: typeof v === "number" ? v : 80 })} />}
                  </Table.Td>
                  <Table.Td>
                    {(c.type === "http" || c.type === "https") && (
                      <TextInput
                        aria-label={t("URL")}
                        w={240}
                        disabled={!modify}
                        placeholder={t("From the record")}
                        description={c.url.includes(SECRET) ? t("Saved credentials are kept while the address stays the same") : undefined}
                        value={c.url}
                        onChange={(e) => setCheck(i, { url: e.currentTarget.value })}
                      />
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Switch aria-label={t("Alerts")} disabled={!modify} checked={c.alerts} onChange={(e) => setCheck(i, { alerts: e.currentTarget.checked })} />
                  </Table.Td>
                  <Table.Td>
                    {modify && (
                      <ActionIcon variant="subtle" color="red" aria-label={t("Remove health check {{name}}", { name: c.name })} onClick={() => setChecks(checks.filter((_, j) => j !== i))}>
                        <IconTrash size={16} />
                      </ActionIcon>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
        {modify && (
          <Group mt="xs">
            <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => setChecks([...checks, { was: null, name: "", type: "tcp", interval: 60, retries: 3, timeout: 10, port: 80, url: "", alerts: true }])}>
              {t("Add a health check")}
            </Button>
          </Group>
        )}
      </Card>
      <Card withBorder padding="sm">
        <Title order={5}>{t("Networks under maintenance")}</Title>
        <Text size="xs" c="dimmed" mb="xs">
          {t("Addresses in these networks report Maintenance while the row is switched on; the first network holding an address decides.")}
        </Text>
        <Stack gap="xs">
          {maintenance.map((m, i) => (
            <Group key={i} align="flex-end" wrap="nowrap">
              <TextInput style={{ flex: 1 }} aria-label={t("Network")} placeholder="192.0.2.0/24" disabled={!modify} value={m.network} onChange={(e) => setMaintenance(maintenance.map((x, j) => (j === i ? { ...x, network: e.currentTarget.value } : x)))} />
              <Switch mb={8} aria-label={t("Enabled")} disabled={!modify} checked={m.enabled} onChange={(e) => setMaintenance(maintenance.map((x, j) => (j === i ? { ...x, enabled: e.currentTarget.checked } : x)))} />
              {modify && (
                <ActionIcon mb={4} variant="subtle" color="red" aria-label={t("Remove {{name}}", { name: m.network || t("network") })} onClick={() => setMaintenance(maintenance.filter((_, j) => j !== i))}>
                  <IconTrash size={16} />
                </ActionIcon>
              )}
            </Group>
          ))}
          {modify && (
            <Group>
              <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => setMaintenance([...maintenance, { network: "", enabled: true }])}>
                {t("Add a network")}
              </Button>
            </Group>
          )}
        </Stack>
      </Card>
      {modify && (
        <Group>
          <Button loading={saving} disabled={invalid} onClick={save}>
            {t("Save")}
          </Button>
        </Group>
      )}
    </Stack>
  );
}
