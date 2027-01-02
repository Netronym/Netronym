// The query log: newest first, filtered on the server, paged with "Load more".
import { ActionIcon, Anchor, Autocomplete, Badge, Button, Card, Code, Collapse, Group, Menu, Select, SimpleGrid, Stack, Switch, Table, Text, TextInput, Tooltip } from "@mantine/core";
import { useDebouncedValue, useMediaQuery } from "@mantine/hooks";
import { IconDownload, IconFilter, IconPlayerPause, IconPlayerPlay, IconRefresh, IconShieldCheck, IconTrash } from "@tabler/icons-react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { useAuth } from "../auth";
import { clientLabel, clientSecondary } from "../components/clientlabel";
import { dedupeById, useLiveQueryLog } from "../components/live";
import { NodeSelect } from "../components/NodeSelect";
import { PageHeader } from "../components/PageHeader";
import { QuickRuleMenu } from "../components/QuickRuleMenu";
import { apiFetch, saveBlob } from "../components/download";
import { confirmDelete, showError } from "../components/util";

type Row = Schemas["LogRow"];

const KIND_COLORS: Record<string, string> = {
  blocked: "red",
  rewritten: "violet",
  cached: "teal",
  authoritative: "blue",
  recursive: "gray",
  refused: "orange",
  dropped: "dark",
};

export function KindBadge({ kind }: { kind: string }) {
  const { t } = useTranslation();
  return (
    <Badge size="sm" variant="light" color={KIND_COLORS[kind] ?? "gray"}>
      {t(kind)}
    </Badge>
  );
}

function elapsed(us: number) {
  return us >= 1000 ? `${(us / 1000).toFixed(1)} ms` : `${us} µs`;
}

export function QueryLogPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const [name, setName] = useState(params.get("name") ?? "");
  const [client, setClient] = useState(params.get("client") ?? "");
  const [group, setGroup] = useState(params.get("group") ?? "");
  const [upstream, setUpstream] = useState(params.get("upstream") ?? "");
  const kind = params.get("kind");
  const rcode = params.get("rcode");
  const protocol = params.get("protocol");
  const dnssec = params.get("dnssec");
  const node = params.get("node") ?? "";
  const [live, setLive] = useState(false);
  const [paused, setPaused] = useState(false);
  const [liveError, setLiveError] = useState<string | null>(null);
  // On a phone the eight filters would push every row off the screen: they fold behind a toggle.
  const narrow = useMediaQuery("(max-width: 48em)", false, { getInitialValueInEffect: false });
  const [filtersOpen, setFiltersOpen] = useState(false);
  // This node's log is followed by the stream; another node's and the cluster's are polled.
  const localLive = live && !node;
  const [debouncedName] = useDebouncedValue(name, 300);
  const [debouncedClient] = useDebouncedValue(client, 300);
  const [debouncedGroup] = useDebouncedValue(group, 300);
  const [debouncedUpstream] = useDebouncedValue(upstream, 300);
  const filters = {
    name: debouncedName || undefined,
    client: debouncedClient || undefined,
    group: debouncedGroup || undefined,
    kind: kind || undefined,
    rcode: rcode || undefined,
    protocol: protocol || undefined,
    upstream: debouncedUpstream || undefined,
    dnssec: dnssec || undefined,
  };
  const log = useInfiniteQuery({
    queryKey: ["querylog", filters, node],
    queryFn: ({ pageParam }) =>
      unwrap(
        api.GET("/querylog", {
          params: {
            query: {
              ...filters,
              limit: 100,
              node: node || undefined,
              ...(typeof pageParam === "string" ? { cursor: pageParam } : { before: pageParam ?? undefined }),
            },
          },
        }),
      ),
    initialPageParam: null as number | string | null,
    getNextPageParam: (last) => last.cursor ?? last.next ?? undefined,
    refetchInterval: live && node ? 2000 : false,
  });
  // The stream continues after the newest row of the first page, taken once per view and filters.
  const seedKey = `${localLive}|${JSON.stringify(filters)}`;
  const seed = useRef<{ key: string; after: number } | null>(null);
  if (!localLive) seed.current = null;
  else if (log.isSuccess && seed.current?.key !== seedKey) seed.current = { key: seedKey, after: log.data.pages[0]?.entries[0]?.id ?? 0 };
  const stream = useLiveQueryLog({ enabled: localLive && seed.current?.key === seedKey, paused, filters, after: seed.current?.after ?? null });
  useEffect(() => {
    if (stream.error) {
      setLiveError(stream.error);
      setLive(false);
    }
  }, [stream.error]);
  const groups = useQuery({
    queryKey: ["groups"],
    queryFn: () => unwrap(api.GET("/filtering/groups")),
    enabled: can("filtering"),
  });
  const exportLog = async (format: "csv" | "jsonl") => {
    const q = new URLSearchParams({ format });
    for (const [k, v] of Object.entries(filters)) if (v) q.set(k, v);
    try {
      const r = await apiFetch(`/querylog/export?${q.toString()}`);
      saveBlob(await r.blob(), `netronym-querylog.${format}`);
    } catch (e) {
      showError(e);
    }
  };
  const clear = useMutation({
    mutationFn: () => unwrap(api.DELETE("/querylog")),
    onSuccess: () => {
      stream.reset();
      void qc.invalidateQueries({ queryKey: ["querylog"] });
    },
    onError: showError,
  });
  const pageRows: Row[] = (log.data?.pages ?? []).flatMap((p) => p.entries);
  const rows: Row[] = localLive ? dedupeById([...stream.rows, ...pageRows]) : pageRows;
  const activeFilters = [name, client, group, upstream, kind, rcode, protocol, dnssec].filter(Boolean).length;
  const setParam = (k: string, v: string | null) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    setParams(next, { replace: true });
  };

  return (
    <>
      <PageHeader
        title={t("Query log")}
        description={t("Every query the server answered or dropped, newest first. Clients whose policy turns the query log off are not listed.")}
        actions={
          <Group gap="xs">
            <NodeSelect value={node} onChange={(v) => setParam("node", v || null)} />
            <Tooltip label={t("Other nodes and the cluster view refresh every 2 seconds")} disabled={!node}>
              <div>
                <Switch
                  label={t("Live")}
                  checked={live}
                  onChange={(e) => {
                    setLive(e.currentTarget.checked);
                    setPaused(false);
                    setLiveError(null);
                  }}
                />
              </div>
            </Tooltip>
            {localLive && (
              <Tooltip label={paused ? t("Resume live view") : t("Pause live view")}>
                <ActionIcon variant="default" size="lg" aria-label={paused ? t("Resume live view") : t("Pause live view")} onClick={() => setPaused(!paused)}>
                  {paused ? <IconPlayerPlay size={18} /> : <IconPlayerPause size={18} />}
                </ActionIcon>
              </Tooltip>
            )}
            <Menu position="bottom-end">
              <Menu.Target>
                <Button variant="default" leftSection={<IconDownload size={16} />}>
                  {t("Export")}
                </Button>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Item onClick={() => void exportLog("csv")}>{t("CSV")}</Menu.Item>
                <Menu.Item onClick={() => void exportLog("jsonl")}>{t("JSON Lines")}</Menu.Item>
              </Menu.Dropdown>
            </Menu>
            <Tooltip label={t("Refresh")}>
              <ActionIcon variant="default" size="lg" aria-label={t("Refresh")} onClick={() => void log.refetch()}>
                <IconRefresh size={18} />
              </ActionIcon>
            </Tooltip>
            {can("logs", "delete") && (
              <Button variant="subtle" color="red" leftSection={<IconTrash size={16} />} onClick={() => confirmDelete(t("the query log"), () => clear.mutate())}>
                {t("Clear")}
              </Button>
            )}
          </Group>
        }
      />
      {localLive && stream.skipped > 0 && (
        <Text c="dimmed" size="xs" mb="xs">
          {t("{{n}} queries were not shown live to keep up; turn Live off to browse them", { n: stream.skipped })}
        </Text>
      )}
      {localLive && stream.gap && (
        <Text c="dimmed" size="xs" mb="xs">
          {t("Some queries are missing from the live view; turn Live off to browse them all")}
        </Text>
      )}
      {localLive && stream.enabledOnServer === false && (
        <Text c="dimmed" size="xs" mb="xs">
          {t("The query log is turned off")}
        </Text>
      )}
      {liveError && (
        <Text c="red" size="xs" mb="xs">
          {t("The live view ended ({{reason}}); turn Live on to try again", { reason: liveError })}
        </Text>
      )}
      <Card withBorder mb="md">
        {narrow && (
          <Button
            variant="subtle"
            fullWidth
            leftSection={<IconFilter size={16} />}
            rightSection={activeFilters > 0 ? <Badge size="sm" circle>{activeFilters}</Badge> : undefined}
            aria-expanded={filtersOpen}
            onClick={() => setFiltersOpen(!filtersOpen)}
          >
            {t("Filters")}
          </Button>
        )}
        <Collapse expanded={!narrow || filtersOpen}>
        <SimpleGrid cols={{ base: 1, sm: 2, md: 4 }} verticalSpacing="xs" mt={narrow ? "xs" : 0}>
          <TextInput
            label={t("Name")}
            placeholder="example.com, *.google.com"
            title={t("Part of the name, or a pattern: * any characters, ? one character")}
            value={name}
            onChange={(e) => {
              setName(e.currentTarget.value);
              setParam("name", e.currentTarget.value || null);
            }}
          />
          <TextInput
            label={t("Client")}
            placeholder={t("Address or name, 192.0.2.*")}
            title={t("Exactly, or a pattern: * any characters, ? one character")}
            value={client}
            onChange={(e) => {
              setClient(e.currentTarget.value);
              setParam("client", e.currentTarget.value || null);
            }}
          />
          <Autocomplete
            label={t("Group")}
            placeholder={t("Name, lab-*")}
            title={t("Exactly, or a pattern: * any characters, ? one character")}
            data={(groups.data ?? []).map((g) => g.name)}
            value={group}
            onChange={(v) => {
              setGroup(v);
              setParam("group", v || null);
            }}
          />
          <Select
            label={t("Outcome")}
            placeholder={t("All")}
            clearable
            value={kind}
            onChange={(v) => setParam("kind", v)}
            data={[
              { value: "filtered", label: t("Blocked or rewritten") },
              { value: "blocked", label: t("blocked") },
              { value: "allowed", label: t("Allowed by a rule") },
              { value: "rewritten", label: t("rewritten") },
              { value: "cached", label: t("cached") },
              { value: "recursive", label: t("recursive") },
              { value: "authoritative", label: t("authoritative") },
              { value: "refused", label: t("refused") },
              { value: "dropped", label: t("dropped") },
            ]}
          />
          <Select
            label={t("Protocol")}
            placeholder={t("All")}
            clearable
            value={protocol}
            onChange={(v) => setParam("protocol", v)}
            data={["udp", "tcp", "tls", "https", "quic"]}
          />
          <TextInput
            label={t("Upstream")}
            placeholder="9.9.9.9, *quad9*"
            value={upstream}
            onChange={(e) => {
              setUpstream(e.currentTarget.value);
              setParam("upstream", e.currentTarget.value || null);
            }}
          />
          <Select
            label={t("DNSSEC")}
            placeholder={t("All")}
            clearable
            value={dnssec}
            onChange={(v) => setParam("dnssec", v)}
            data={[
              { value: "validated", label: t("Validated") },
              { value: "unvalidated", label: t("Not validated") },
            ]}
          />
        </SimpleGrid>
        </Collapse>
      </Card>
      <Card withBorder padding={0}>
        <Table.ScrollContainer minWidth={900}>
          <Table striped highlightOnHover verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Time")}</Table.Th>
                <Table.Th>{t("Client")}</Table.Th>
                <Table.Th>{t("Question")}</Table.Th>
                <Table.Th>{t("Outcome")}</Table.Th>
                <Table.Th>{t("Answer")}</Table.Th>
                <Table.Th>{t("Time taken")}</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((r) => (
                <Table.Tr key={r.id} data-testid="querylog-row">
                  <Table.Td style={{ whiteSpace: "nowrap" }}>
                    <Text size="sm">{new Date(r.time_ms).toLocaleTimeString()}</Text>
                    <Text size="xs" c="dimmed">
                      {new Date(r.time_ms).toLocaleDateString()}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Anchor
                      component="button"
                      type="button"
                      size="sm"
                      c="inherit"
                      onClick={() => {
                        setClient(clientLabel(r));
                        setParam("client", clientLabel(r));
                      }}
                    >
                      {clientLabel(r)}
                    </Anchor>
                    <Text size="xs" c="dimmed">
                      {[...clientSecondary(r), ...(r.group ? [r.group] : []), r.protocol, ...(r.node ? [r.node] : [])].join(" · ")}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm" style={{ wordBreak: "break-all" }}>
                      {r.qname}
                    </Text>
                    <Text size="xs" c="dimmed">
                      {r.qtype}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Stack gap={2}>
                      <Group gap={4}>
                        <KindBadge kind={r.kind} />
                        {r.rcode !== "NOERROR" && r.rcode !== "NONE" && (
                          <Badge size="sm" variant="outline" color="gray">
                            {r.rcode}
                          </Badge>
                        )}
                      </Group>
                      {r.service && (
                        <Text size="xs" c="dimmed">
                          {t("Service: {{name}}", { name: r.service })}
                        </Text>
                      )}
                      {r.rule && (
                        <Code style={{ fontSize: 11, wordBreak: "break-all" }} title={r.reason ?? undefined}>
                          {r.rule}
                        </Code>
                      )}
                      {r.reason === "allow_list" && can("filtering") && (
                        <Text size="xs" c="dimmed">
                          {t("Allowed by a rule")}
                        </Text>
                      )}
                    </Stack>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" style={{ wordBreak: "break-all", fontFamily: "monospace" }}>
                      {r.answer ?? "—"}
                    </Text>
                    {(r.upstream || r.dnssec) && (
                      <Group gap={4} mt={2}>
                        {r.upstream && (
                          <Text size="xs" c="dimmed" style={{ wordBreak: "break-all" }}>
                            {t("via {{server}}", { server: r.upstream })}
                          </Text>
                        )}
                        {r.dnssec && (
                          <Tooltip label={t("DNSSEC validated")}>
                            <IconShieldCheck size={14} color="var(--mantine-color-green-6)" aria-label={t("DNSSEC validated")} />
                          </Tooltip>
                        )}
                      </Group>
                    )}
                  </Table.Td>
                  <Table.Td style={{ whiteSpace: "nowrap" }}>
                    <Text size="xs">{r.kind === "dropped" ? "—" : elapsed(r.elapsed_us)}</Text>
                  </Table.Td>
                  <Table.Td>
                    <QuickRuleMenu
                      domain={r.qname}
                      blocked={r.kind === "blocked"}
                      client={r.client}
                      clientName={r.client_name}
                      persistentClient={r.persistent}
                      group={r.group}
                      onFilter={() => {
                        setName(r.qname);
                        setParam("name", r.qname);
                      }}
                    />
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
        {rows.length === 0 && !log.isLoading && (
          <Text c="dimmed" ta="center" p="lg">
            {t("No queries match.")}
          </Text>
        )}
      </Card>
      {log.hasNextPage && (
        <Group justify="center" mt="md">
          <Button variant="default" onClick={() => void log.fetchNextPage()} loading={log.isFetchingNextPage}>
            {t("Load more")}
          </Button>
        </Group>
      )}
      {can("filtering") && (
        <Text size="xs" c="dimmed" mt="md">
          {t("Why is a name blocked or allowed?")} <Link to="/filtering/check">{t("Check a name")}</Link>
        </Text>
      )}
    </>
  );
}
