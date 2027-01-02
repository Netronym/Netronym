import { AreaChart } from "@mantine/charts";
import { Alert, Badge, Button, Card, Group, Menu, Progress, SegmentedControl, SimpleGrid, Stack, Text, Title } from "@mantine/core";
import { IconChartTreemap, IconDeviceTv, IconPlayerPause, IconPlayerPlay, IconShieldCheck, IconShieldOff } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { useServerEvents } from "../components/live";
import { MessageList, useMessages } from "../components/Messages";
import { QuickRuleMenu } from "../components/QuickRuleMenu";
import { AnomaliesCard } from "../components/AnomaliesCard";
import { SuspectsCard } from "../components/SuspectsCard";
import { UpstreamHealthCard } from "../components/UpstreamHealthCard";
import { useAuth } from "../auth";
import { showError, when } from "../components/util";
import { NodeSelect } from "../components/NodeSelect";
import { PageHeader } from "../components/PageHeader";
import { PAUSE_CHOICES } from "../components/pause";

export function useFilteringStatus() {
  return useQuery({ queryKey: ["filtering"], queryFn: () => unwrap(api.GET("/filtering")) });
}

export function ProtectionCard() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const status = useFilteringStatus();
  const pause = useMutation({
    mutationFn: (minutes: number) => unwrap(api.POST("/filtering/pause", { body: { minutes } })),
    onSuccess: (data) => qc.setQueryData(["filtering"], data),
    onError: showError,
  });
  const s = status.data;
  const active = s?.active ?? false;
  return (
    <Card withBorder padding="lg">
      <Group justify="space-between" align="flex-start">
        <Stack gap={4}>
          <Group gap="xs">
            {active ? <IconShieldCheck color="var(--mantine-color-green-6)" /> : <IconShieldOff color="var(--mantine-color-orange-6)" />}
            <Title order={4}>{t("Protection")}</Title>
            <Badge color={active ? "green" : "orange"} variant="light">
              {active ? t("Active") : s?.protection ? t("Paused") : t("Off")}
            </Badge>
          </Group>
          {s?.paused_until && (
            <Text size="sm" c="dimmed">
              {t("Paused until {{time}}", { time: when(s.paused_until) })}
            </Text>
          )}
          <Text size="sm" c="dimmed">
            {t("{{block}} blocking rules, {{allow}} allow rules", {
              block: (s?.block_rules ?? 0).toLocaleString(),
              allow: (s?.allow_rules ?? 0).toLocaleString(),
            })}
          </Text>
        </Stack>
        {can("filtering", "modify") && s?.protection && (
          s.paused_until ? (
            <Button variant="light" leftSection={<IconPlayerPlay size={16} />} onClick={() => pause.mutate(0)} loading={pause.isPending}>
              {t("Resume")}
            </Button>
          ) : (
            <Menu>
              <Menu.Target>
                <Button variant="light" color="orange" leftSection={<IconPlayerPause size={16} />} loading={pause.isPending}>
                  {t("Pause")}
                </Button>
              </Menu.Target>
              <Menu.Dropdown>
                {PAUSE_CHOICES.map(([m, label]) => (
                  <Menu.Item key={m} onClick={() => pause.mutate(m)}>
                    {t(label)}
                  </Menu.Item>
                ))}
              </Menu.Dropdown>
            </Menu>
          )
        )}
      </Group>
    </Card>
  );
}

type Summary = Schemas["Summary"];
type Span = "hour" | "day" | "week" | "month" | "year";

function Stat({ label, value, sub, color }: { label: string; value: string; sub?: string; color?: string }) {
  return (
    <Card withBorder padding="md">
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      <Text size="xl" fw={700} c={color}>
        {value}
      </Text>
      {sub && (
        <Text size="xs" c="dimmed">
          {sub}
        </Text>
      )}
    </Card>
  );
}

function TopList({ title, items, link, blocked }: { title: string; items: Schemas["Top"][]; link?: (name: string) => string; blocked?: boolean }) {
  const { t } = useTranslation();
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <Card withBorder padding="md">
      <Title order={5} mb="xs">
        {title}
      </Title>
      {items.length === 0 && (
        <Text size="sm" c="dimmed">
          {t("Nothing yet")}
        </Text>
      )}
      <Stack gap={6}>
        {items.map((i) => (
          <div key={i.name}>
            <Group justify="space-between" wrap="nowrap" gap="xs">
              <Text size="sm" truncate="end" style={{ minWidth: 0 }}>
                {link ? <Link to={link(i.name)}>{i.name}</Link> : i.name}
              </Text>
              <Group gap={4} wrap="nowrap">
                <Text size="sm" c="dimmed">
                  {i.count.toLocaleString()}
                </Text>
                {blocked !== undefined && <QuickRuleMenu domain={i.name} blocked={blocked} />}
              </Group>
            </Group>
            <Progress value={(i.count / max) * 100} size="xs" />
          </div>
        ))}
      </Stack>
    </Card>
  );
}

function UpstreamList({ items }: { items: Schemas["UpstreamTop"][] }) {
  const { t } = useTranslation();
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <Card withBorder padding="md">
      <Title order={5} mb="xs">
        {t("Upstream servers")}
      </Title>
      {items.length === 0 && (
        <Text size="sm" c="dimmed">
          {t("Nothing yet")}
        </Text>
      )}
      <Stack gap={6}>
        {items.map((i) => (
          <div key={i.name}>
            <Group justify="space-between" wrap="nowrap" gap="xs">
              <Text size="sm" truncate="end" style={{ minWidth: 0 }}>
                {i.name}
              </Text>
              <Text size="sm" c="dimmed" style={{ whiteSpace: "nowrap" }}>
                {i.count.toLocaleString()} · {i.average_ms.toFixed(1)} ms
              </Text>
            </Group>
            <Progress value={(i.count / max) * 100} size="xs" color="grape" />
          </div>
        ))}
      </Stack>
    </Card>
  );
}

function bytes(n?: number | null) {
  if (n == null) return "—";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function duration(secs: number) {
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  return d > 0 ? `${d}d ${h}h` : h > 0 ? `${h}h ${m}m` : `${m}m`;
}

const DASHBOARD_MESSAGES = 3;

/** The node a per-node request names: none for this node and for `cluster` (which only merges the alerts). */
const nodeParam = (node: string) => (node && node !== "cluster" ? node : undefined);

function MessagesCard({ node }: { node: string }) {
  const { t } = useTranslation();
  const messages = useMessages(node);
  const list = messages.data ?? [];
  if (list.length === 0) return null;
  return (
    <Stack gap="xs" mb="md">
      <MessageList list={list.slice(0, DASHBOARD_MESSAGES)} />
      {list.length > DASHBOARD_MESSAGES && (
        <Group justify="flex-end">
          <Button component={Link} to="/notifications" size="compact-sm" variant="subtle">
            {t("View all {{n}} notifications", { n: list.length })}
          </Button>
        </Group>
      )}
    </Stack>
  );
}

function VersionLine({ node }: { node: string }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const target = nodeParam(node);
  const update = useQuery({ queryKey: ["system-update", target ?? ""], queryFn: () => unwrap(api.GET("/system/update", { params: { query: { node: target } } })) });
  const check = useMutation({
    mutationFn: () => unwrap(api.POST("/system/update/check", { params: { query: { node: target } } })),
    onSuccess: (u) => {
      qc.setQueryData(["system-update", target ?? ""], u);
      void qc.invalidateQueries({ queryKey: ["messages"] });
    },
    onError: showError,
  });
  const u = update.data;
  if (!u) return null;
  let status: ReactNode = null;
  if (u.update_available && u.latest) {
    status = (
      <Badge color="blue" variant="light" component="a" href={u.url ?? undefined} target="_blank" rel="noreferrer" style={{ cursor: "pointer" }}>
        {t("{{v}} available", { v: u.latest })}
      </Badge>
    );
  } else if (u.error) {
    status = <Text size="xs" c="dimmed" title={u.error}>{t("Update check failed")}</Text>;
  } else if (u.latest) {
    status = <Text size="xs" c="dimmed">{t("Up to date")}</Text>;
  }
  return (
    <Group gap="xs" data-testid="version-line">
      <Text size="sm">Netronym {u.current}</Text>
      {status}
      {can("settings", "modify") && (
        <Button size="compact-xs" variant="subtle" loading={check.isPending} onClick={() => check.mutate()}>
          {t("Check for updates")}
        </Button>
      )}
    </Group>
  );
}

function SystemCard({ node }: { node: string }) {
  const { t } = useTranslation();
  const target = nodeParam(node);
  const sys = useQuery({ queryKey: ["system", target ?? ""], queryFn: () => unwrap(api.GET("/system", { params: { query: { node: target } } })), refetchInterval: 30_000 });
  const s = sys.data;
  if (!s) return null;
  const h = s.host;
  const memUsed = h.memory_total_bytes && h.memory_available_bytes != null ? h.memory_total_bytes - h.memory_available_bytes : null;
  const diskUsed = h.disk_total_bytes && h.disk_free_bytes != null ? h.disk_total_bytes - h.disk_free_bytes : null;
  return (
    <Card withBorder padding="md">
      <Group gap="xs" mb="xs">
        <Title order={5}>{t("System")}</Title>
        {node === "cluster" && (
          <Text size="xs" c="dimmed" data-testid="system-this-node">
            {t("this node")}
          </Text>
        )}
        {target && (
          <Badge variant="outline" size="sm" tt="none">
            {target}
          </Badge>
        )}
      </Group>
      <VersionLine node={node} />
      <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="xs" mt="xs">
        <div>
          <Text size="xs" c="dimmed">{t("Uptime")}</Text>
          <Text size="sm">{duration(s.uptime_secs)}</Text>
        </div>
        <div>
          <Text size="xs" c="dimmed">{t("Server memory")}</Text>
          <Text size="sm">{bytes(h.process_memory_bytes)}</Text>
        </div>
        <div>
          <Text size="xs" c="dimmed">{t("Load")}</Text>
          <Text size="sm">{h.load ? h.load.map((l) => l.toFixed(2)).join(" ") : "—"}</Text>
        </div>
        <div>
          <Text size="xs" c="dimmed">{t("Cache")}</Text>
          <Text size="sm">{t("{{n}} entries", { n: s.cache_entries.toLocaleString() })}</Text>
        </div>
        <div>
          <Text size="xs" c="dimmed">{t("Host memory")}</Text>
          <Text size="sm">{memUsed != null ? `${bytes(memUsed)} / ${bytes(h.memory_total_bytes)}` : "—"}</Text>
          {memUsed != null && h.memory_total_bytes ? <Progress value={(memUsed / h.memory_total_bytes) * 100} size="xs" /> : null}
        </div>
        <div>
          <Text size="xs" c="dimmed">{t("Disk")}</Text>
          <Text size="sm">{diskUsed != null ? `${bytes(diskUsed)} / ${bytes(h.disk_total_bytes)}` : "—"}</Text>
          {diskUsed != null && h.disk_total_bytes ? <Progress value={(diskUsed / h.disk_total_bytes) * 100} size="xs" /> : null}
        </div>
        <div>
          <Text size="xs" c="dimmed">{t("Query log")}</Text>
          <Text size="sm">{bytes(s.query_log_bytes)}</Text>
        </div>
        <div>
          <Text size="xs" c="dimmed">{t("Zones")}</Text>
          <Text size="sm">{s.zones.toLocaleString()}</Text>
        </div>
      </SimpleGrid>
    </Card>
  );
}

function label(span: Span, ms: number) {
  const d = new Date(ms);
  if (span === "hour" || span === "day") return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  if (span === "week") return d.toLocaleString([], { weekday: "short", hour: "2-digit" });
  return d.toLocaleDateString([], { month: "short", day: "numeric" });
}

function StatsSection({ node, setNode }: { node: string; setNode: (v: string) => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const [span, setSpan] = useState<Span>("day");
  const stats = useQuery({
    queryKey: ["stats", span, node],
    queryFn: () => unwrap(api.GET("/stats", { params: { query: { span, node: node || undefined } } })),
    refetchInterval: 30_000,
  });
  const s: Summary | undefined = stats.data;
  const tot = s?.totals;
  const pct = (n?: number) => (tot && tot.total ? `${((100 * (n ?? 0)) / tot.total).toFixed(1)}%` : "—");
  const logLink = can("logs") ? (q: string) => `/querylog?${q}` : undefined;
  return (
    <Stack mt="md">
      {!node && can("logs") && <AnomaliesCard />}
      {!node && can("filtering", "view") && <SuspectsCard hideWhenEmpty />}
      <Group justify="space-between">
        <Group gap="xs">
          <Title order={4}>{t("Statistics")}</Title>
          <NodeSelect value={node} onChange={setNode} />
          <Button component={Link} to={node ? `/visuals?node=${encodeURIComponent(node)}` : "/visuals"} size="compact-xs" variant="light" leftSection={<IconChartTreemap size={14} />}>
            {t("Visuals")}
          </Button>
          <Button component={Link} to={node ? `/wall?node=${encodeURIComponent(node)}` : "/wall"} size="compact-xs" variant="light" leftSection={<IconDeviceTv size={14} />}>
            {t("Wall display")}
          </Button>
        </Group>
        <SegmentedControl
          size="xs"
          value={span}
          onChange={(v) => setSpan(v as Span)}
          data={[
            { value: "hour", label: t("Hour") },
            { value: "day", label: t("Day") },
            { value: "week", label: t("Week") },
            { value: "month", label: t("Month") },
            { value: "year", label: t("Year") },
          ]}
        />
      </Group>
      {!!s?.unreachable_nodes?.length && (
        <Alert color="yellow">{t("Not included (no answer): {{nodes}}", { nodes: s.unreachable_nodes.join(", ") })}</Alert>
      )}
      <SimpleGrid cols={{ base: 2, sm: 3, lg: 6 }}>
        <Stat label={t("Queries")} value={(tot?.total ?? 0).toLocaleString()} sub={s ? t("{{n}} clients", { n: s.clients }) : undefined} />
        <Stat label={t("Blocked")} value={(tot?.blocked ?? 0).toLocaleString()} sub={pct(tot?.blocked)} color="red" />
        <Stat label={t("Cached")} value={(tot?.cached ?? 0).toLocaleString()} sub={pct(tot?.cached)} color="teal" />
        <Stat label={t("Authoritative")} value={(tot?.authoritative ?? 0).toLocaleString()} sub={pct(tot?.authoritative)} />
        <Stat label={t("Failures")} value={((tot?.server_failure ?? 0) + (tot?.refused ?? 0)).toLocaleString()} sub={t("NXDOMAIN {{n}}", { n: (tot?.nx_domain ?? 0).toLocaleString() })} color="orange" />
        <Stat label={t("Average time")} value={s ? `${s.average_ms.toFixed(1)} ms` : "—"} />
      </SimpleGrid>
      <Card withBorder padding="md">
        <AreaChart
          h={260}
          data={(s?.series ?? []).map((p) => ({ time: label(span, p.time_ms), [t("Allowed")]: p.total - p.blocked, [t("Blocked")]: p.blocked }))}
          dataKey="time"
          type="stacked"
          withDots={false}
          curveType="monotone"
          xAxisProps={{ interval: "equidistantPreserveStart" }}
          series={[
            { name: t("Allowed"), color: "blue.6" },
            { name: t("Blocked"), color: "red.6" },
          ]}
          aria-label={t("Queries over time")}
        />
      </Card>
      <SimpleGrid cols={{ base: 1, md: 3 }}>
        <TopList title={t("Top clients")} items={s?.top_clients ?? []} link={logLink && ((n) => logLink(`client=${encodeURIComponent(n)}`))} />
        <TopList
          title={t("Top domains")}
          items={s?.top_domains ?? []}
          link={logLink && ((n) => logLink(`name=${encodeURIComponent(n)}`))}
          blocked={can("filtering", "modify") ? false : undefined}
        />
        <TopList
          title={t("Top blocked domains")}
          items={s?.top_blocked ?? []}
          link={logLink && ((n) => logLink(`name=${encodeURIComponent(n)}&kind=blocked`))}
          blocked={can("filtering", "modify") ? true : undefined}
        />
      </SimpleGrid>
      <SimpleGrid cols={{ base: 1, md: 3 }}>
        <UpstreamList items={s?.top_upstreams ?? []} />
        <TopList title={t("Top blocked clients")} items={s?.top_blocked_clients ?? []} link={logLink && ((n) => logLink(`client=${encodeURIComponent(n)}&kind=blocked`))} />
        <TopList title={t("Record types")} items={s?.query_types ?? []} />
      </SimpleGrid>
      <SimpleGrid cols={{ base: 1, md: 3 }}>
        <TopList title={t("Protocols")} items={s?.protocols ?? []} />
      </SimpleGrid>
      <UpstreamHealthCard node={node} />
    </Stack>
  );
}

export function DashboardPage() {
  const { t } = useTranslation();
  const { can, status } = useAuth();
  const qc = useQueryClient();
  const [node, setNode] = useState("");
  // Protection and messages change on the server first; the events keep this page current.
  useServerEvents([...(can("filtering") ? ["protection", "filtering"] : []), ...(can("dashboard") ? ["message"] : [])], (type) => {
    if (type !== "message") void qc.invalidateQueries({ queryKey: ["filtering"] });
    if (type === "message" || type === "resync") void qc.invalidateQueries({ queryKey: ["messages"] });
  });
  return (
    <>
      <PageHeader title={t("Dashboard")} description={t("Netronym {{version}}", { version: status?.version ?? "" })} />
      {can("dashboard") && <MessagesCard node={node} />}
      {can("filtering") && <ProtectionCard />}
      {can("dashboard") && <StatsSection node={node} setNode={setNode} />}
      {can("dashboard") && (
        <Stack mt="md">
          <SystemCard node={node} />
        </Stack>
      )}
    </>
  );
}
