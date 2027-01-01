import { Badge, Button, Center, Loader, Drawer, Group, Menu, Select, Stack, Switch, Table, Text, Textarea, TextInput, Title, UnstyledButton } from "@mantine/core";
import { IconArrowDown, IconArrowUp, IconSearch, IconSelector } from "@tabler/icons-react";
import { useDisclosure } from "@mantine/hooks";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { EditConflict, applyPatch, etagOf, mergePatch, patchWithRetry } from "../../components/patch";
import { PauseControl, useNow } from "../../components/pause";
import { useLevelCounts } from "../../components/levelcounts";
import { useAuth } from "../../auth";
import { ObjectId } from "../../components/ObjectId";
import { PageHeader } from "../../components/PageHeader";
import { PolicyEditor, cleanPolicy } from "../../components/PolicyEditor";
import { PreviewButton } from "../../components/PreviewButton";
import { checkLink, queryLogLink } from "../../components/querylinks";
import { confirmDelete, showError, showSaved, showWarning } from "../../components/util";
import { notifications } from "@mantine/notifications";
import { policyOf, policySummary } from "./GroupsPage";
import { ListInput } from "../../components/ListInput";
import { CLASS_LABEL, DeviceBadge, classOptions, type DeviceClass } from "../../components/device";
import { sourceTypeLabel } from "../settings/ClientSourceSettings";
import { groupByAddress, type Level } from "../../components/inherit";
import { compareBy, ipKey, matchesQuery, type SortDir } from "../../components/tablesort";
import type { TFunction } from "i18next";

type Client = Schemas["ClientConfig"];
type RuntimeClient = Schemas["RuntimeClientInfo"];

/// A new client from a runtime client: named by its host name, identified by its address and MAC.
/**
 * What a client inherits from: its group if it has one, else the group its address puts it in
 * (by network, as the server does), then the global settings.
 */
function clientParents(
  c: Client,
  groups: Schemas["GroupConfig"][],
  global: Schemas["Policy"] | undefined,
  t: TFunction,
): { parents: Level[]; parentsNote?: string } {
  const levels: Level[] = [];
  let note: string | undefined;
  const named = c.group ? groups.find((g) => g.name === c.group) : undefined;
  const byAddress = named ? null : groupByAddress(c.ids, groups);
  const group = named ?? byAddress;
  if (group) {
    levels.push({ policy: policyOf(group), source: t("group {{name}}", { name: group.name }) });
  }
  if (global) levels.push({ policy: global, source: t("global") });
  if (!c.group) {
    note = byAddress
      ? t("Without a group of its own, this client takes the group of the network it queries from: {{group}} for its address here.", { group: byAddress.name })
      : t("Without a group of its own, this client takes the group of the network it queries from; inherited values below are the global ones.");
  }
  return { parents: levels, parentsNote: note };
}

/** What Save sends for a client: the editable fields, without empty tags. */
export function clientBody(c: Client): Record<string, unknown> {
  return {
    ...cleanPolicy(policyOf(c)),
    name: c.name.trim(),
    ids: c.ids,
    group: c.group ?? null,
    kind: c.kind ?? null,
    tags: c.tags?.length ? c.tags : undefined,
    enabled: c.enabled !== false,
    comment: c.comment?.trim() || undefined,
  };
}

type SeenKey = "ip" | "mac" | "name" | "device" | "level" | "queries" | "last";

/** A new client from a seen address, with the name and group its device guess suggests. */
function fromRuntime(r: RuntimeClient): Client {
  const ids = [r.ip, ...(r.mac ? [r.mac] : [])];
  return {
    name: r.device?.suggested_name || (r.name ?? "").split(".")[0] || r.ip,
    ids,
    group: r.device?.suggested_group ?? undefined,
  };
}

/** Whether an editor opened from `r` has a name or group filled in from the device guess. */
const suggestedFrom = (r: RuntimeClient) => !!(r.device?.suggested_name || r.device?.suggested_group);

const SOURCES: Record<string, string> = { hosts_file: "hosts file", dhcp: "DHCP", rdns: "reverse DNS", arp: "neighbour table", whois: "WHOIS", mdns: "mDNS", router: "router" };

export function ClientsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const clients = useQuery({ queryKey: ["clients"], queryFn: () => unwrap(api.GET("/filtering/clients")) });
  const groups = useQuery({ queryKey: ["groups"], queryFn: () => unwrap(api.GET("/filtering/groups")) });
  const global = useQuery({ queryKey: ["global"], queryFn: () => unwrap(api.GET("/filtering/global")) });
  const runtime = useQuery({ queryKey: ["runtime-clients"], queryFn: () => unwrap(api.GET("/filtering/runtime-clients")) });
  const activity = useQuery({
    queryKey: ["client-activity"],
    queryFn: () => unwrap(api.GET("/querylog/clients", { params: { query: {} } })),
    enabled: can("logs"),
  });
  const seen = new Map((activity.data ?? []).map((a) => [a.client, a]));
  const counts = useLevelCounts();
  const countOf = new Map((counts.data?.clients ?? []).map((c) => [c.id, c]));
  const [clientSort, setClientSort] = useState<{ key: "queries" | "blocked"; dir: SortDir } | null>(null);
  const sortClients = (key: "queries" | "blocked") => setClientSort((s) => (s?.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: "desc" }));
  const clientRows = [...(clients.data ?? [])].sort((a, b) => (clientSort ? compareBy(a, b, (c) => countOf.get(c.id ?? "")?.[clientSort.key] ?? 0, clientSort.dir) : 0));
  const CountTh = ({ k, children }: { k: "queries" | "blocked"; children: React.ReactNode }) => (
    <Table.Th>
      <UnstyledButton onClick={() => sortClients(k)} aria-label={t("Sort by {{column}}", { column: String(children) })}>
        <Group gap={4} wrap="nowrap">
          <Text size="sm" fw={600}>
            {children}
          </Text>
          {clientSort?.key !== k ? <IconSelector size={14} opacity={0.4} /> : clientSort.dir === "asc" ? <IconArrowUp size={14} /> : <IconArrowDown size={14} />}
        </Group>
      </UnstyledButton>
    </Table.Th>
  );
  const [seenQuery, setSeenQuery] = useState("");
  const [seenLevel, setSeenLevel] = useState<string | null>(null);
  const [seenSort, setSeenSort] = useState<{ key: SeenKey; dir: SortDir }>({ key: "last", dir: "desc" });
  const sortSeen = (key: SeenKey) =>
    setSeenSort((s) => (s.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: key === "last" || key === "queries" ? "desc" : "asc" }));
  const seenKey = (r: RuntimeClient, key: SeenKey): string | number | null | undefined => {
    const a = seen.get(r.ip);
    switch (key) {
      case "ip":
        return ipKey(r.ip);
      case "mac":
        return r.mac;
      case "name":
        return r.name;
      case "device":
        return r.device?.product ?? r.device?.class ?? "";
      case "level":
        return r.client ?? r.group ?? "";
      case "queries":
        return a?.queries ?? r.queries;
      case "last":
        return a?.last_ms ?? r.last_seen_ms;
    }
  };
  const seenRows = [...(runtime.data ?? [])]
    .filter((r) => matchesQuery([r.ip, r.mac, r.vendor, r.name, r.client, r.group, r.device?.product, r.device?.class], seenQuery))
    .filter((r) =>
      seenLevel === null
        ? true
        : seenLevel === "@unconfigured"
          ? !r.client
          : seenLevel === "@global"
            ? !r.client && !r.group
            : r.group === seenLevel || r.client === seenLevel,
    )
    .sort((a, b) => compareBy(a, b, (r) => seenKey(r, seenSort.key), seenSort.dir));
  const SortTh = ({ k, children }: { k: SeenKey; children: React.ReactNode }) => (
    <Table.Th>
      <UnstyledButton onClick={() => sortSeen(k)} aria-label={t("Sort by {{column}}", { column: String(children) })}>
        <Group gap={4} wrap="nowrap">
          <Text size="sm" fw={600}>
            {children}
          </Text>
          {seenSort.key !== k ? <IconSelector size={14} opacity={0.4} /> : seenSort.dir === "asc" ? <IconArrowUp size={14} /> : <IconArrowDown size={14} />}
        </Group>
      </UnstyledButton>
    </Table.Th>
  );
  const [opened, { open, close }] = useDisclosure();
  const [original, setOriginal] = useState<string | null>(null);
  const [draft, setDraft] = useState<Client>({ name: "", ids: [] });
  // What the drawer was opened with (as Save would send it) and its tag, for saving a diff.
  const [base, setBase] = useState<Record<string, unknown> | null>(null);
  const [etag, setEtag] = useState<string | null>(null);
  // True from opening an editor until its GET returns: the form is not shown, so nothing is typed into a stale draft.
  const [loading, setLoading] = useState(false);
  const editSeq = useRef(0);
  // True when the editor opened for a new client has a name or group from the device guess.
  const [hinted, setHinted] = useState(false);
  const closeEditor = () => {
    editSeq.current += 1;
    setLoading(false);
    close();
  };
  const readClient = async (name: string) => {
    const r = await api.GET("/filtering/clients/{name}", { params: { path: { name } } });
    const raw = await unwrap(Promise.resolve(r));
    return { raw, value: clientBody(raw), etag: etagOf(r) };
  };
  const save = useMutation({
    mutationFn: async (c: Client) => {
      if (!original) return unwrap(api.POST("/filtering/clients", { body: clientBody(c) as Client }));
      return patchWithRetry({
        base: base ?? {},
        next: clientBody(c),
        etag,
        send: (patch, tag) =>
          api.PATCH("/filtering/clients/{name}", {
            params: { path: { name: original }, header: tag ? { "If-Match": tag } : undefined },
            body: patch as never,
          }),
        reread: () => readClient(original),
      });
    },
    onSuccess: (saved) => {
      closeEditor();
      void qc.invalidateQueries({ queryKey: ["clients"] });
      void qc.invalidateQueries({ queryKey: ["runtime-clients"] });
      // null: nothing was changed, so nothing was sent.
      if (saved !== null) showSaved();
    },
    onError: (e) => {
      if (e instanceof EditConflict) {
        setBase(e.base);
        setEtag(e.etag);
        setDraft(applyPatch(e.fresh as Client, e.patch));
        showWarning(
          t("Changed elsewhere"),
          t("Since you opened it, {{fields}} changed elsewhere (for example in Home Assistant). Your changes are shown on top of the current settings: check them and save again.", { fields: e.fields.join(", ") }),
        );
        return;
      }
      showError(e);
    },
  });
  const pause = useMutation({
    mutationFn: (v: { name: string; minutes: number }) =>
      unwrap(api.POST("/filtering/clients/{name}/pause", { params: { path: { name: v.name } }, body: { minutes: v.minutes } })),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["clients"] });
      void qc.invalidateQueries({ queryKey: ["runtime-clients"] });
    },
    onError: showError,
  });
  const now = useNow();
  const groupPaused = (name?: string | null) => {
    const until = name ? groups.data?.find((g) => g.name === name)?.paused_until : null;
    return !!until && Date.parse(until) > now;
  };
  const remove = useMutation({
    mutationFn: (name: string) => unwrap(api.DELETE("/filtering/clients/{name}", { params: { path: { name } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["clients"] }),
    onError: showError,
  });
  /** Opens an editor; `preset` (a suggestion) is put over the saved client but not saved. */
  const edit = async (c: Client | null, isNew = false, preset?: Partial<Client>, hint = false) => {
    setHinted(hint);
    if (isNew || !c) {
      editSeq.current += 1;
      setLoading(false);
      setOriginal(null);
      setBase(null);
      setEtag(null);
      setDraft(c ?? { name: "", ids: [] });
      open();
      return;
    }
    // The list may be stale: edit what the server has now, showing a loader until it arrives.
    const seq = ++editSeq.current;
    setOriginal(c.name);
    setBase(null);
    setEtag(null);
    setDraft({ name: c.name, ids: [] });
    setLoading(true);
    open();
    try {
      const fresh = await readClient(c.name);
      if (seq !== editSeq.current) return;
      setBase(fresh.value);
      setEtag(fresh.etag);
      setDraft({ ...fresh.raw, ...preset });
      setLoading(false);
    } catch (e) {
      if (seq !== editSeq.current) return;
      closeEditor();
      showError(e);
    }
  };
  const modify = can("filtering", "modify");
  const assign = useMutation({
    mutationFn: (v: { ip: string; group: string }) => unwrap(api.POST("/filtering/runtime-clients/{ip}/assign", { params: { path: { ip: v.ip } }, body: { group: v.group } })),
    onSuccess: (c, v) => {
      for (const key of ["clients", "runtime-clients", "stats-clients"]) void qc.invalidateQueries({ queryKey: [key] });
      notifications.show({ message: t("{{name}} is now in {{group}}", { name: c.name, group: v.group }), color: "green" });
    },
    onError: showError,
  });
  const identify = useMutation({
    mutationFn: () => unwrap(api.POST("/filtering/runtime-clients/identify")),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["runtime-clients"] }),
    onError: showError,
  });
  // "Add as a client" from the query log: /filtering/clients?add=<address>&name=<name>.
  const [params, setParams] = useSearchParams();
  const addParam = params.get("add");
  useEffect(() => {
    if (!addParam || !modify) return;
    const known = runtime.data?.find((r) => r.ip === addParam);
    if (!known && runtime.isLoading) return;
    const r = known ?? { ip: addParam, name: params.get("name"), mac: null, source: null, client: null, group: null, queries: 0 };
    void edit(fromRuntime(r), true, undefined, suggestedFrom(r));
    setParams({}, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [addParam, runtime.data, runtime.isLoading]);
  return (
    <>
      <PageHeader
        title={t("Clients")}
        description={t("Devices identified by address, network, MAC address, ClientID (from DoT/DoH/DoQ) or host name (host:name). A client's own settings override its group's.")}
        actions={modify && <Button onClick={() => void edit(null)}>{t("Add a client")}</Button>}
      />
      <Table.ScrollContainer minWidth={700}>
        <Table striped highlightOnHover>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Name")}</Table.Th>
              <Table.Th>{t("Identifiers")}</Table.Th>
              <Table.Th>{t("Group")}</Table.Th>
              <Table.Th>{t("Own settings")}</Table.Th>
              {counts.data && <CountTh k="queries">{t("Queries (24 h)")}</CountTh>}
              {counts.data && <CountTh k="blocked">{t("Blocked (24 h)")}</CountTh>}
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {clientRows.map((c) => (
              <Table.Tr key={c.name} opacity={c.enabled === false ? 0.6 : 1}>
                <Table.Td>
                  <Text size="sm" fw={500}>
                    {c.name}{" "}
                    {c.enabled === false && (
                      <Badge color="gray" size="xs">
                        {t("disabled")}
                      </Badge>
                    )}
                  </Text>
                  {c.group && groupPaused(c.group) && (
                    <Text size="xs" c="orange" opacity={0.8}>
                      {t("paused through group {{name}}", { name: c.group })}
                    </Text>
                  )}
                  {c.comment && (
                    <Text size="xs" c="dimmed">
                      {c.comment}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  <Text size="sm" ff="monospace">
                    {c.ids.join(", ")}
                  </Text>
                </Table.Td>
                <Table.Td>{c.group ? <Badge variant="light">{c.group}</Badge> : <Text c="dimmed" size="sm">{t("by network")}</Text>}</Table.Td>
                <Table.Td>
                  <Group gap={4}>
                    {policySummary(policyOf(c), t).map((s) => (
                      <Badge key={s} size="sm" variant="outline">
                        {s}
                      </Badge>
                    ))}
                  </Group>
                </Table.Td>
                {counts.data && (
                  <Table.Td data-testid="client-queries">{(countOf.get(c.id ?? "")?.queries ?? 0).toLocaleString()}</Table.Td>
                )}
                {counts.data && <Table.Td>{(countOf.get(c.id ?? "")?.blocked ?? 0).toLocaleString()}</Table.Td>}
                <Table.Td>
                  <Group gap={4} justify="flex-end" wrap="nowrap">
                    {can("logs") && (
                      <Button component={Link} to={queryLogLink({ client: c.name })} size="compact-xs" variant="subtle" aria-label={t("Show the queries of {{name}}", { name: c.name })}>
                        {t("Queries")}
                      </Button>
                    )}
                    {(() => {
                      const to = checkLink(c, runtime.data);
                      return (
                        to && (
                          <Button component={Link} to={to} size="compact-xs" variant="subtle" aria-label={t("Check what filtering does for {{name}}", { name: c.name })}>
                            {t("Check")}
                          </Button>
                        )
                      );
                    })()}
                    <PauseControl
                      name={c.name}
                      pausedUntil={c.paused_until}
                      canModify={modify}
                      loading={pause.isPending && pause.variables?.name === c.name}
                      onPause={(minutes) => pause.mutate({ name: c.name, minutes })}
                    />
                    {modify && (
                      <Button size="compact-xs" variant="light" onClick={() => void edit(c)}>
                        {t("Edit")}
                      </Button>
                    )}
                    {can("filtering", "delete") && (
                      <Button size="compact-xs" variant="subtle" color="red" onClick={() => confirmDelete(c.name, () => remove.mutate(c.name))}>
                        {t("Delete")}
                      </Button>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      {clients.data?.length === 0 && (
        <Text c="dimmed" ta="center" mt="xl">
          {t("No persistent clients yet.")}
        </Text>
      )}
      <Title order={4} mt="xl">
        {t("Seen on the network")}
      </Title>
      <Text c="dimmed" size="sm" mb="sm">
        {t("Every address that has queried this server, and those its neighbour table, DHCP leases, hosts files and reverse lookups know. Click a column to sort.")}
      </Text>
      <Group mb="sm" gap="sm" wrap="wrap">
        {modify && (
          <Button variant="light" loading={identify.isPending} onClick={() => identify.mutate()}>
            {t("Identify devices now")}
          </Button>
        )}
        {identify.data && (
          <Text size="sm" c="dimmed" data-testid="identify-result">
            {t("{{identified}} of {{devices}} recognised", { identified: identify.data.identified, devices: identify.data.devices })}
          </Text>
        )}
        {identify.data?.signatures_error && (
          <Text size="sm" c="red" data-testid="identify-signatures-error">
            {t("The signatures file is not in use: {{error}}", { error: identify.data.signatures_error })}
          </Text>
        )}
        <TextInput
          leftSection={<IconSearch size={16} />}
          placeholder={t("Address, MAC, vendor, name or device")}
          aria-label={t("Search seen addresses")}
          value={seenQuery}
          onChange={(e) => setSeenQuery(e.currentTarget.value)}
          w={320}
        />
        <Select
          aria-label={t("Client or group")}
          placeholder={t("Every client and group")}
          clearable
          value={seenLevel}
          onChange={setSeenLevel}
          data={[
            { value: "@unconfigured", label: t("Not a client yet") },
            { value: "@global", label: t("Global settings (no group)") },
            ...(groups.data ?? []).map((g) => ({ value: g.name, label: t("Group {{name}}", { name: g.name }) })),
            ...(clients.data ?? []).map((c) => ({ value: c.name, label: t("Client {{name}}", { name: c.name }) })),
          ]}
          w={240}
        />
        <Text size="sm" c="dimmed">
          {t("{{n}} of {{total}}", { n: seenRows.length, total: runtime.data?.length ?? 0 })}
        </Text>
      </Group>
      <Table.ScrollContainer minWidth={700}>
        <Table striped highlightOnHover aria-label={t("Seen on the network")}>
          <Table.Thead>
            <Table.Tr>
              <SortTh k="ip">{t("Address")}</SortTh>
              <SortTh k="mac">{t("MAC address")}</SortTh>
              <SortTh k="name">{t("Name")}</SortTh>
              <SortTh k="device">{t("Device")}</SortTh>
              <SortTh k="level">{t("Client or group")}</SortTh>
              <SortTh k="queries">{t("Queries")}</SortTh>
              <SortTh k="last">{t("Last seen")}</SortTh>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {seenRows.map((r) => (
              <Table.Tr key={r.ip}>
                <Table.Td ff="monospace">{r.ip}</Table.Td>
                <Table.Td>
                  <Text size="sm" ff="monospace">
                    {r.mac ?? ""}
                  </Text>
                  {r.vendor && (
                    <Text size="xs" c="dimmed">
                      {r.vendor}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  {r.name}
                  {r.source && (
                    <Badge ml="xs" size="xs" variant="outline" tt="none" data-testid="name-source">
                      {r.source_type && r.source_name ? `${t(sourceTypeLabel(r.source_type))} (${r.source_name})` : t(SOURCES[r.source] ?? r.source)}
                    </Badge>
                  )}
                </Table.Td>
                <Table.Td>{r.device ? <DeviceBadge device={r.device} /> : <Text c="dimmed" size="sm">—</Text>}</Table.Td>
                <Table.Td>
                  {r.client ? <Badge variant="filled">{r.client}</Badge> : r.group ? <Badge variant="light">{r.group}</Badge> : <Text c="dimmed" size="sm">{t("global settings")}</Text>}
                </Table.Td>
                <Table.Td>
                  {(() => {
                    const a = seen.get(r.ip);
                    const q = a?.queries ?? (r.last_seen_ms ? r.queries : null);
                    return q == null ? (
                      <Text size="sm" c="dimmed">—</Text>
                    ) : (
                      <Text size="sm">
                        {q.toLocaleString()}
                        {a && a.blocked > 0 && (
                          <Text span size="xs" c="red">
                            {" "}
                            {t("({{b}} blocked)", { b: a.blocked.toLocaleString() })}
                          </Text>
                        )}
                      </Text>
                    );
                  })()}
                </Table.Td>
                <Table.Td>
                  {(() => {
                    const last = seen.get(r.ip)?.last_ms ?? r.last_seen_ms;
                    return last ? <Text size="sm">{new Date(last).toLocaleString()}</Text> : <Text size="sm" c="dimmed">—</Text>;
                  })()}
                </Table.Td>
                <Table.Td>
                  <Group justify="flex-end">
                    {can("logs") && (
                      <Button component={Link} to={queryLogLink({ client: r.ip })} size="compact-xs" variant="subtle" aria-label={t("Show the queries of {{name}}", { name: r.ip })}>
                        {t("Queries")}
                      </Button>
                    )}
                    {can("dashboard") && (
                      <Button component={Link} to={`/devices/${encodeURIComponent(r.ip)}`} size="compact-xs" variant="subtle" aria-label={t("Show the activity of {{name}}", { name: r.ip })}>
                        {t("Activity")}
                      </Button>
                    )}
                    {modify && !r.client && (
                      <Button size="compact-xs" variant="light" onClick={() => void edit(fromRuntime(r), true, undefined, suggestedFrom(r))}>
                        {t("Add as client")}
                      </Button>
                    )}
                    {modify && (groups.data?.length ?? 0) > 0 && (
                      <Menu withinPortal>
                        <Menu.Target>
                          <Button size="compact-xs" variant="subtle" loading={assign.isPending && assign.variables?.ip === r.ip} aria-label={t("Assign {{name}} to a group", { name: r.ip })}>
                            {t("Assign to group")}
                          </Button>
                        </Menu.Target>
                        <Menu.Dropdown>
                          {(groups.data ?? []).map((g) => (
                            <Menu.Item key={g.name} onClick={() => assign.mutate({ ip: r.ip, group: g.name })}>
                              {g.name}
                            </Menu.Item>
                          ))}
                        </Menu.Dropdown>
                      </Menu>
                    )}
                    {modify && r.client && r.device?.suggested_group && (
                      <Button size="compact-xs" variant="subtle" onClick={() => void edit({ name: r.client ?? "", ids: [] }, false, { group: r.device?.suggested_group })}>
                        {t("Suggest group: {{group}}", { group: r.device.suggested_group })}
                      </Button>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      {runtime.data?.length === 0 && (
        <Text c="dimmed" ta="center" mt="md">
          {t("No addresses seen yet.")}
        </Text>
      )}
      <Drawer opened={opened} onClose={closeEditor} position="right" size="lg" title={original ? t("Edit client {{name}}", { name: original }) : t("Add a client")}>
        {loading ? (
          <Center py="xl">
            <Loader aria-label={t("Loading")} />
          </Center>
        ) : (
          <Stack>
            {original && (
              <Group gap="xs">
                {can("logs") && (
                  <Button component={Link} to={queryLogLink({ client: original })} size="compact-xs" variant="light" aria-label={t("Show the queries of {{name}}", { name: original })}>
                    {t("Queries")}
                  </Button>
                )}
                {(() => {
                  const saved = clients.data?.find((x) => x.name === original);
                  const to = saved && checkLink(saved, runtime.data);
                  return (
                    to && (
                      <Button component={Link} to={to} size="compact-xs" variant="light" aria-label={t("Check what filtering does for {{name}}", { name: original })}>
                        {t("Check")}
                      </Button>
                    )
                  );
                })()}
              </Group>
            )}
            {original && <ObjectId id={clients.data?.find((x) => x.name === original)?.id} />}
            {hinted && !original && (
              <Text size="sm" c="dimmed" data-testid="guess-hint">
                {t("Suggested from the device guess")}
              </Text>
            )}
            <TextInput label={t("Name")} required value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.currentTarget.value })} />
            <Switch
              label={t("Enabled")}
              description={t("A disabled client is ignored: its devices are treated as unknown clients")}
              checked={draft.enabled !== false}
              onChange={(e) => setDraft({ ...draft, enabled: e.currentTarget.checked })}
            />
            <Textarea label={t("Comment")} autosize minRows={1} value={draft.comment ?? ""} onChange={(e) => setDraft({ ...draft, comment: e.currentTarget.value })} />
            <ListInput sort
              label={t("Identifiers")}
              description={t("IP addresses, networks, MAC addresses, ClientIDs or host:name")}
              placeholder="192.168.1.20, aa:bb:cc:dd:ee:ff, laptop, host:laptop.home.arpa"
              value={draft.ids}
              onChange={(ids) => setDraft({ ...draft, ids })}
            />
            <Select
              label={t("Group")}
              placeholder={t("The group matching its address")}
              data={(groups.data ?? []).map((g) => g.name)}
              value={draft.group ?? null}
              onChange={(group) => setDraft({ ...draft, group })}
              clearable
            />
            <Select
              label={t("Device type")}
              description={t("Overrides the guess; a suggestion only, it doesn't change filtering")}
              data={[
                { value: "auto", label: t("Guess automatically") },
                ...classOptions(t),
                { value: "unknown", label: t(CLASS_LABEL.unknown) },
              ]}
              value={draft.kind ?? "auto"}
              onChange={(kind) => setDraft({ ...draft, kind: kind && kind !== "auto" ? (kind as DeviceClass) : null })}
              allowDeselect={false}
            />
            {(() => {
              const guess = original
                ? (runtime.data ?? [])
                    .filter((r) => r.client === original && r.device)
                    .sort((a, b) => (b.device?.score ?? 0) - (a.device?.score ?? 0))[0]?.device
                : undefined;
              return (
                guess && (
                  <Group gap="xs" data-testid="looks-like">
                    <Text size="sm">{t("Looks like:")}</Text>
                    <DeviceBadge device={guess} />
                    {guess.suggested_group && guess.suggested_group !== draft.group && (
                      <Button size="compact-xs" variant="light" onClick={() => setDraft({ ...draft, group: guess.suggested_group })}>
                        {t("Use suggested group {{group}}", { group: guess.suggested_group })}
                      </Button>
                    )}
                  </Group>
                )
              );
            })()}
            <ListInput sort label={t("Tags")} description={t("For $ctag rules")} value={draft.tags ?? []} onChange={(tags) => setDraft({ ...draft, tags })} />
            <PolicyEditor
              {...clientParents(draft, groups.data ?? [], global.data, t)}
              value={policyOf(draft)}
              onChange={(p) => setDraft({ name: draft.name, ids: draft.ids, group: draft.group, kind: draft.kind, tags: draft.tags, enabled: draft.enabled, comment: draft.comment, ...p })} />
            <Group justify="flex-end" mt="md">
              <Button variant="default" onClick={closeEditor}>
                {t("Cancel")}
              </Button>
              <PreviewButton
                disabled={!draft.name.trim() || draft.ids.length === 0}
                change={() => {
                  if (!original) return { op: "add_client", body: clientBody(draft) as Client };
                  const patch = mergePatch(base ?? {}, clientBody(draft));
                  return Object.keys(patch).length ? { op: "patch_client", name: original, patch: patch as never } : null;
                }}
              />
              <Button
                loading={save.isPending}
                disabled={!draft.name.trim() || draft.ids.length === 0}
                onClick={() => save.mutate(draft)}
              >
                {t("Save")}
              </Button>
            </Group>
          </Stack>
        )}
      </Drawer>
    </>
  );
}
