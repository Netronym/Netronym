// The change history: who changed what and when, with the difference.
import { Alert, Badge, Button, Card, Group, Menu, SegmentedControl, Select, SimpleGrid, Table, Text, TextInput } from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { IconDownload } from "@tabler/icons-react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { ChangeView } from "../../components/ChangeView";
import { NodeSelect } from "../../components/NodeSelect";
import { PageHeader } from "../../components/PageHeader";
import { actionLabel, actorText, CATEGORIES, categoryActions, categoryOf, searchState, sinceOf, targetLink } from "../../components/audit";
import { apiFetch, saveBlob } from "../../components/download";
import { showError } from "../../components/util";

export function AuditPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  // The URL holds the filters, so following a link to this page (a zone's History button)
  // while on it changes them too.
  const actor = params.get("actor") ?? "";
  const target = params.get("target") ?? "";
  const [debouncedActor] = useDebouncedValue(actor, 300);
  const [debouncedTarget] = useDebouncedValue(target, 300);
  // The kind is a category when the URL's action list is one of them, else the list itself.
  const urlActions = params.get("action") ?? "";
  const category = categoryOf(urlActions);
  const actions = urlActions || undefined;
  const period = params.get("period") ?? (params.get("since") ? "custom" : "all");
  const [now] = useState(() => Date.now());
  const since = period === "custom" ? (params.get("since") ?? "") : sinceOf(period, now);
  const node = params.get("node") ?? "";
  const [open, setOpen] = useState<string | null>(null);
  const allowed = can("administration");

  const filters = {
    actor: debouncedActor || undefined,
    action: actions,
    target: debouncedTarget || undefined,
    since: since || undefined,
    node: node || undefined,
  };
  const log = useInfiniteQuery({
    queryKey: ["audit", filters],
    enabled: allowed,
    queryFn: ({ pageParam }) =>
      unwrap(
        api.GET("/audit", {
          params: { query: { ...filters, limit: 100, ...(typeof pageParam === "string" ? { cursor: pageParam } : { before: pageParam ?? undefined }) } },
        }),
      ),
    initialPageParam: null as number | string | null,
    getNextPageParam: (last) => last.cursor ?? last.next ?? undefined,
  });
  const pages = log.data?.pages ?? [];
  const rows = pages.flatMap((p) => p.entries);
  const unreachable = [...new Set(pages.flatMap((p) => p.unreachable_nodes ?? []))];
  // The times the user chose to keep searching, for the filters they were chosen under.
  const filterKey = JSON.stringify(filters);
  const [continuedBy, setContinuedBy] = useState({ key: filterKey, n: 0 });
  const continued = continuedBy.key === filterKey ? continuedBy.n : 0;
  const state = searchState(pages, !!log.hasNextPage, continued);
  const { fetchNextPage, isFetching, isError } = log;
  useEffect(() => {
    if (state === "searching" && !isFetching && !isError) void fetchNextPage();
  }, [state, isFetching, isError, fetchNextPage, pages.length]);
  const setParam = (k: string, v: string | null) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    setParams(next, { replace: true });
  };
  const exportLog = async (format: "csv" | "jsonl") => {
    const q = new URLSearchParams({ format });
    for (const [k, v] of Object.entries(filters)) if (v) q.set(k, v);
    try {
      const r = await apiFetch(`/audit/export?${q.toString()}`);
      saveBlob(await r.blob(), `netronym-changes.${format}`);
    } catch (e) {
      showError(e);
    }
  };

  if (!allowed) {
    return (
      <>
        <PageHeader title={t("Change history")} />
        <Text c="dimmed">{t("You do not have access to the change history.")}</Text>
      </>
    );
  }
  return (
    <>
      <PageHeader
        title={t("Change history")}
        description={t("Who changed what and when, with the difference. Secrets are never recorded, only that they changed.")}
        actions={
          <Group gap="xs">
            <NodeSelect value={node} onChange={(v) => setParam("node", v || null)} />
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
          </Group>
        }
      />
      {unreachable.length > 0 && (
        <Alert color="orange" mb="md">
          {t("Not included (no answer): {{nodes}}", { nodes: unreachable.join(", ") })}
        </Alert>
      )}
      <Card withBorder mb="md">
        <SimpleGrid cols={{ base: 1, sm: 2, md: 4 }} verticalSpacing="xs">
          <TextInput
            label={t("Who")}
            placeholder={t("A user or token name, ali*")}
            value={actor}
            onChange={(e) => setParam("actor", e.currentTarget.value || null)}
          />
          <Select
            label={t("Kind of change")}
            placeholder={t("All")}
            clearable
            value={category || null}
            onChange={(v) => setParam("action", categoryActions(v) || null)}
            data={CATEGORIES.map((c) => ({ value: c.value, label: t(c.label) }))}
          />
          <TextInput
            label={t("Target")}
            placeholder={t("A zone, user or client")}
            value={target}
            onChange={(e) => setParam("target", e.currentTarget.value || null)}
          />
          <div>
            <Text size="sm" fw={500} mb={4}>
              {t("Period")}
            </Text>
            <SegmentedControl
              fullWidth
              value={period === "custom" ? "all" : period}
              onChange={(v) => {
                const next = new URLSearchParams(params);
                next.delete("since");
                if (v === "all") next.delete("period");
                else next.set("period", v);
                setParams(next, { replace: true });
              }}
              data={[
                { value: "24h", label: t("24 h") },
                { value: "7d", label: t("7 days") },
                { value: "30d", label: t("30 days") },
                { value: "all", label: t("All") },
              ]}
            />
          </div>
        </SimpleGrid>
      </Card>
      <Card withBorder padding={0}>
        <Table.ScrollContainer minWidth={900}>
          <Table highlightOnHover verticalSpacing="xs" aria-label={t("Change history")}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Time")}</Table.Th>
                {node === "cluster" && <Table.Th>{t("Node")}</Table.Th>}
                <Table.Th>{t("Who")}</Table.Th>
                <Table.Th>{t("What")}</Table.Th>
                <Table.Th>{t("Target")}</Table.Th>
                <Table.Th>{t("Changes")}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((e) => {
                const key = `${e.node ?? ""}/${e.uid}`;
                const link = targetLink(e);
                const expanded = open === key;
                return [
                  <Table.Tr key={key} data-testid="audit-row" style={{ cursor: "pointer" }} onClick={() => setOpen(expanded ? null : key)}>
                    <Table.Td style={{ whiteSpace: "nowrap" }}>
                      <Text size="sm">{new Date(e.time_ms).toLocaleTimeString()}</Text>
                      <Text size="xs" c="dimmed">
                        {new Date(e.time_ms).toLocaleDateString()}
                      </Text>
                    </Table.Td>
                    {node === "cluster" && <Table.Td>{e.node}</Table.Td>}
                    <Table.Td>
                      <Group gap={6} wrap="nowrap">
                        <Text size="sm">{actorText(e.actor)}</Text>
                        <Badge size="xs" variant="light">
                          {e.actor.via}
                        </Badge>
                      </Group>
                      <Text size="xs" c="dimmed">
                        {[e.actor.address, e.actor.origin_node ? t("via {{node}}", { node: e.actor.origin_node }) : null].filter(Boolean).join(" · ")}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm">{t(actionLabel(e.action))}</Text>
                      <Text size="xs" c="dimmed">
                        {e.action}
                      </Text>
                    </Table.Td>
                    <Table.Td onClick={(ev) => link && ev.stopPropagation()}>
                      {link && e.target ? (
                        <Text size="sm" component={Link} to={link}>
                          {e.target}
                        </Text>
                      ) : (
                        <Text size="sm">{e.target}</Text>
                      )}
                    </Table.Td>
                    <Table.Td>{e.changes.filter((c) => c.kind !== "note").length || "—"}</Table.Td>
                  </Table.Tr>,
                  expanded && (
                    <Table.Tr key={`${key}-detail`} data-testid="audit-detail">
                      <Table.Td colSpan={node === "cluster" ? 6 : 5}>
                        <ChangeView entry={e} />
                      </Table.Td>
                    </Table.Tr>
                  ),
                ];
              })}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
        {rows.length === 0 && !log.isPending && state === "done" && (
          <Text c="dimmed" size="sm" p="md">
            {t("No changes match.")}
          </Text>
        )}
        {rows.length === 0 && state === "searching" && (
          <Text c="dimmed" size="sm" p="md">
            {t("Searching…")}
          </Text>
        )}
        {state === "stalled" && (
          <Text c="dimmed" size="sm" p="md">
            {t("No matches yet")}
          </Text>
        )}
      </Card>
      {state !== "done" && (
        <Group justify="center" mt="md">
          <Button
            variant="default"
            loading={log.isFetchingNextPage}
            onClick={() => {
              if (state === "stalled") setContinuedBy({ key: filterKey, n: continued + 1 });
              void log.fetchNextPage();
            }}
          >
            {state === "stalled" ? t("Keep searching") : t("Load more")}
          </Button>
        </Group>
      )}
    </>
  );
}
