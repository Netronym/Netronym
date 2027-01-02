import { ActionIcon, Badge, Button, Checkbox, Group, Modal, NumberInput, Popover, SegmentedControl, Stack, Switch, Table, Text, TextInput, Tooltip } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { IconHeartbeat, IconPencil, IconRefresh, IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { ListHealthModal } from "../../components/ListHealthModal";
import { PreviewButton } from "../../components/PreviewButton";
import { listLabel } from "../../components/FilterListPicker";
import { ListCatalogPicker, addUrl, urlKey, type CatalogEntry } from "../../components/ListCatalogPicker";
import { ListInput } from "../../components/ListInput";
import { healthBadges, listUpdateBody, mirrorsBody, spanLabel } from "../../components/lists";
import { SuspectsCard } from "../../components/SuspectsCard";
import { confirmDelete, showError, showSaved, when } from "../../components/util";

type List = Schemas["ListInfo"];

/** Lists whose URL (scheme and host in any case), kind and mode another list has already. */
export function duplicateCount(lists: { url: string; kind?: string | null; mode?: string | null }[]): number {
  const seen = new Set<string>();
  let n = 0;
  for (const l of lists) {
    const k = `${l.kind ?? "block"} ${l.mode ?? "enforce"} ${urlKey(l.url)}`;
    if (seen.has(k)) n++;
    else seen.add(k);
  }
  return n;
}

type Trial = Schemas["TrialListStats"];

/** What a trial list would have blocked on this node, with its most frequent names. */
function TrialStats({ stats, onEnforce, previewEnforce, enforcing }: { stats?: Trial; onEnforce?: () => void; previewEnforce?: () => Schemas["PreviewChange"]; enforcing: boolean }) {
  const { t } = useTranslation();
  return (
    <Group gap="xs" mt={2} data-testid="trial-stats">
      {stats && (
        <Text size="xs">
          {t("Trial since {{since}}: would have blocked {{n}} queries from {{d}} devices", {
            since: when(stats.since),
            n: stats.queries.toLocaleString(),
            d: `${stats.devices.toLocaleString()}${stats.devices_capped ? "+" : ""}`,
          })}
        </Text>
      )}
      {stats && stats.top_names.length > 0 && (
        <Popover position="bottom-start" withArrow shadow="md">
          <Popover.Target>
            <Button size="compact-xs" variant="subtle">
              {t("Top names")}
            </Button>
          </Popover.Target>
          <Popover.Dropdown>
            <Table withRowBorders={false}>
              <Table.Tbody>
                {stats.top_names.map((n) => (
                  <Table.Tr key={n.name}>
                    <Table.Td>
                      <Text size="xs" component={Link} to={`/filtering/check?name=${encodeURIComponent(n.name)}`}>
                        {n.name}
                      </Text>
                    </Table.Td>
                    <Table.Td ta="right">
                      <Text size="xs">{n.count.toLocaleString()}</Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Popover.Dropdown>
        </Popover>
      )}
      {onEnforce && (
        <Button size="compact-xs" variant="light" loading={enforcing} onClick={onEnforce}>
          {t("Enforce now")}
        </Button>
      )}
      {previewEnforce && <PreviewButton label={t("Preview enforcing")} change={previewEnforce} />}
    </Group>
  );
}

export function ListsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const lists = useQuery({ queryKey: ["lists"], queryFn: () => unwrap(api.GET("/filtering/lists")) });
  const [opened, { open, close }] = useDisclosure();
  const [browsing, { open: browse, close: closeBrowse }] = useDisclosure();
  const [editing, setEditing] = useState<List | null>(null);
  const [params, setParams] = useSearchParams();
  const days = [1, 7, 30].includes(Number(params.get("days"))) ? Number(params.get("days")) : 7;
  const filter = params.get("failed") === "1" ? "failed" : params.get("stale") === "1" ? "stale" : params.get("idle") === "1" ? "idle" : "all";
  const health = useQuery({
    queryKey: ["lists-health", days],
    queryFn: () => unwrap(api.GET("/filtering/lists/health", { params: { query: { days, node: "cluster" } } })),
    refetchInterval: 60_000,
  });
  const healthById = new Map((health.data?.lists ?? []).map((h) => [h.list_id, h]));
  const span = spanLabel(days);
  const failedCount = (lists.data ?? []).filter((l) => l.error).length;
  const staleCount = (lists.data ?? []).filter((l) => healthById.get(l.id)?.stale_since).length;
  const idleCount = (lists.data ?? []).filter((l) => healthById.get(l.id)?.idle).length;
  const shown = (lists.data ?? []).filter(
    (l) => filter === "all" || (filter === "failed" && l.error) || (filter === "stale" && healthById.get(l.id)?.stale_since) || (filter === "idle" && healthById.get(l.id)?.idle),
  );
  const setView = (change: { days?: number; filter?: string }) => {
    const f = change.filter ?? filter;
    const d = change.days ?? days;
    const next: Record<string, string> = {};
    if (f === "failed") next.failed = "1";
    if (f === "stale") next.stale = "1";
    if (f === "idle") next.idle = "1";
    if (d !== 7) next.days = String(d);
    setParams(next, { replace: true });
  };
  const [healthOf, setHealthOf] = useState<List | null>(null);
  const listName = (id: number) => {
    const l = (lists.data ?? []).find((x) => x.id === id);
    return l ? listLabel(l) : `#${id}`;
  };
  const trial = useQuery({
    queryKey: ["lists-trial"],
    queryFn: () => unwrap(api.GET("/filtering/lists/trial")),
    enabled: (lists.data ?? []).some((l) => l.mode === "trial"),
    refetchInterval: 30_000,
  });
  const form = useForm({
    initialValues: { name: "", url: "", kind: "block" as "block" | "allow", mode: "enforce" as "enforce" | "trial", enabled: true, comment: "", stale: "" as number | "", mirrors: [] as string[], useCatalog: true },
    validate: { url: (v) => (v.trim() ? null : t("Enter a URL or a file path")) },
  });
  const changed = () => {
    void qc.invalidateQueries({ queryKey: ["lists"] });
    void qc.invalidateQueries({ queryKey: ["lists-trial"] });
    void qc.invalidateQueries({ queryKey: ["lists-health"] });
    void qc.invalidateQueries({ queryKey: ["filtering"] });
  };
  const formBody = (v: typeof form.values) => ({
    name: v.name.trim() || null,
    url: v.url.trim(),
    kind: v.kind,
    mode: v.kind === "allow" ? ("enforce" as const) : v.mode,
    enabled: v.enabled,
    comment: v.comment.trim() || null,
    stale_after_days: v.stale === "" ? null : v.stale,
    mirrors: mirrorsBody(v.mirrors, v.useCatalog),
  });
  const save = useMutation({
    mutationFn: async (v: typeof form.values) => {
      const body = formBody(v);
      return editing
        ? unwrap(api.PUT("/filtering/lists/{id}", { params: { path: { id: editing.id } }, body }))
        : unwrap(api.POST("/filtering/lists", { body }));
    },
    onSuccess: (l) => {
      close();
      changed();
      showSaved(l.error ? t("Saved, but the download failed: {{error}}", { error: l.error }) : t("Saved: {{n}} rules", { n: l.rule_lines.toLocaleString() }));
    },
    onError: showError,
  });
  const addFromCatalog = useMutation({
    mutationFn: ({ entry, trial }: { entry: CatalogEntry; trial: boolean }) =>
      unwrap(api.POST("/filtering/lists", { body: { name: entry.name, url: addUrl(entry), kind: "block", mode: trial ? "trial" : "enforce", enabled: true, comment: null, stale_after_days: null, mirrors: null } })),
    onSuccess: (l) => {
      changed();
      showSaved(l.error ? t("Saved, but the download failed: {{error}}", { error: l.error }) : t("Saved: {{n}} rules", { n: l.rule_lines.toLocaleString() }));
    },
    onError: showError,
  });
  const toggle = useMutation({
    mutationFn: (l: List) => unwrap(api.PUT("/filtering/lists/{id}", { params: { path: { id: l.id } }, body: listUpdateBody(l, { enabled: !(l.enabled ?? true) }) })),
    onSuccess: changed,
    onError: showError,
  });
  const enforce = useMutation({
    mutationFn: (l: List) => unwrap(api.PUT("/filtering/lists/{id}", { params: { path: { id: l.id } }, body: listUpdateBody(l, { mode: "enforce" }) })),
    onSuccess: (_, l) => {
      changed();
      showSaved(t("{{name}} now blocks", { name: listLabel(l) }));
    },
    onError: showError,
  });
  const remove = useMutation({
    mutationFn: (id: number) => unwrap(api.DELETE("/filtering/lists/{id}", { params: { path: { id } } })),
    onSuccess: changed,
    onError: showError,
  });
  const refresh = useMutation({
    mutationFn: (id?: number) => unwrap(api.POST("/filtering/lists/refresh", { body: { id: id ?? null, force: true } })),
    onSuccess: (r) => {
      changed();
      const failed = r.filter((x) => x.outcome === "failed");
      if (failed.length)
        showError(
          t("{{n}} of {{total}} lists failed, e.g. #{{id}}: {{error}}", { n: failed.length, total: r.length, id: failed[0].id, error: failed[0].error ?? "" }),
        );
      else showSaved(t("{{n}} lists checked, {{u}} updated", { n: r.length, u: r.filter((x) => x.outcome === "updated").length }));
    },
    onError: showError,
  });
  const merge = useMutation({
    mutationFn: () => unwrap(api.POST("/filtering/lists/merge-duplicates")),
    onSuccess: (r) => {
      changed();
      void qc.invalidateQueries({ queryKey: ["messages"] });
      void qc.invalidateQueries({ queryKey: ["groups"] });
      void qc.invalidateQueries({ queryKey: ["clients"] });
      void qc.invalidateQueries({ queryKey: ["global"] });
      showSaved(t("{{n}} duplicate lists merged", { n: r.reduce((n, m) => n + m.removed.length, 0) }));
    },
    onError: showError,
  });
  const duplicates = duplicateCount(lists.data ?? []);
  const edit = (l: List | null) => {
    setEditing(l);
    form.setValues(
      l
        ? { name: l.name ?? "", url: l.url, kind: l.kind ?? "block", mode: l.mode ?? "enforce", enabled: l.enabled ?? true, comment: l.comment ?? "", stale: l.stale_after_days ?? "", mirrors: l.mirrors ?? [], useCatalog: l.mirrors == null || l.mirrors.length > 0 }
        : { name: "", url: "", kind: "block", mode: "enforce", enabled: true, comment: "", stale: "", mirrors: [], useCatalog: true },
    );
    open();
  };
  const modify = can("filtering", "modify");
  const stats = new Map((trial.data ?? []).map((x) => [x.list_id, x]));
  return (
    <>
      <PageHeader
        title={t("Filter lists")}
        description={t("Block lists and allowlists, downloaded and kept up to date. Groups and clients can choose which apply.")}
        actions={
          modify && (
            <>
              {duplicates > 0 && can("filtering", "delete") && (
                <Tooltip label={t("Lists with the same URL are downloaded twice. Groups and clients that use a duplicate keep the merged list.")} multiline w={280}>
                  <Button variant="light" color="orange" loading={merge.isPending} onClick={() => merge.mutate()}>
                    {t("Merge {{n}} duplicates", { n: duplicates })}
                  </Button>
                </Tooltip>
              )}
              <Button variant="default" leftSection={<IconRefresh size={16} />} loading={refresh.isPending && refresh.variables === undefined} onClick={() => refresh.mutate(undefined)}>
                {t("Update all")}
              </Button>
              <Button variant="light" onClick={browse}>
                {t("Browse lists")}
              </Button>
              <Button onClick={() => edit(null)}>{t("Add a list")}</Button>
            </>
          )
        }
      />
      <Group mb="sm" gap="md">
        {(failedCount > 0 || staleCount > 0 || idleCount > 0 || filter !== "all") && (
          <SegmentedControl
            value={filter}
            onChange={(v) => setView({ filter: v })}
            data={[
              { value: "all", label: t("All ({{n}})", { n: lists.data?.length ?? 0 }) },
              { value: "failed", label: t("Failed ({{n}})", { n: failedCount }) },
              { value: "stale", label: t("Stale ({{n}})", { n: staleCount }) },
              { value: "idle", label: t("No matches ({{n}})", { n: idleCount }) },
            ]}
          />
        )}
        <SegmentedControl
          size="xs"
          value={String(days)}
          onChange={(v) => setView({ days: Number(v) })}
          aria-label={t("Window for hits")}
          data={[
            { value: "1", label: spanLabel(1) },
            { value: "7", label: spanLabel(7) },
            { value: "30", label: spanLabel(30) },
          ]}
        />
      </Group>
      <Table.ScrollContainer minWidth={760}>
        <Table striped highlightOnHover>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("On")}</Table.Th>
              <Table.Th>{t("Name")}</Table.Th>
              <Table.Th>{t("Kind")}</Table.Th>
              <Table.Th>{t("Rules")}</Table.Th>
              <Table.Th style={{ whiteSpace: "nowrap" }}>{t("Hits ({{span}})", { span })}</Table.Th>
              <Table.Th>{t("Updated")}</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {shown.map((l) => {
              const h = healthById.get(l.id);
              const badges = healthBadges(h, days, listName);
              return (
              <Table.Tr key={l.id}>
                <Table.Td>
                  <Switch checked={l.enabled ?? true} disabled={!modify} onChange={() => toggle.mutate(l)} aria-label={t("Enabled")} />
                </Table.Td>
                <Table.Td>
                  <Text size="sm" fw={500}>
                    {listLabel(l)}
                  </Text>
                  <Text size="xs" c="dimmed" style={{ overflowWrap: "anywhere" }}>
                    {l.url}
                  </Text>
                  {l.comment && <Text size="xs">{l.comment}</Text>}
                  {badges.length > 0 && (
                    <Group gap={4} mt={2}>
                      {badges.map((b) => (
                        <Tooltip key={b.key} label={b.tooltip} multiline w={280}>
                          <Badge color={b.color} variant="light" data-testid={`badge-${b.key}`}>
                            {b.label}
                          </Badge>
                        </Tooltip>
                      ))}
                    </Group>
                  )}
                  {l.mode === "trial" && <TrialStats
                      stats={stats.get(l.id)}
                      onEnforce={modify ? () => enforce.mutate(l) : undefined}
                      previewEnforce={modify ? () => ({ op: "put_list", id: l.id, body: listUpdateBody(l, { mode: "enforce" }) }) : undefined}
                      enforcing={enforce.isPending && enforce.variables?.id === l.id} />}
                  {l.served_from && (
                    <Group gap={4} mt={2}>
                      <Tooltip
                        label={t("Since {{when}}; the list's own address failed: {{error}}", { when: when(l.served_since), error: l.url_error ?? "" })}
                        multiline
                        w={320}
                      >
                        <Badge color="blue" variant="light" data-testid="badge-mirror">
                          {t("Mirror: {{host}}", { host: l.served_from })}
                        </Badge>
                      </Tooltip>
                    </Group>
                  )}
                  {l.addresses.length > 0 && (
                    <details data-testid={`addresses-${l.id}`}>
                      <summary style={{ cursor: "pointer", fontSize: "var(--mantine-font-size-xs)" }}>{t("Addresses")}</summary>
                      {l.addresses.map((a) => (
                        <Text key={a.url} size="xs" c="dimmed" style={{ overflowWrap: "anywhere" }}>
                          {a.url} · {a.origin === "catalog" ? t("catalog") : t("mirror")}
                          {a.in_use ? ` · ${t("in use")}` : ""}
                        </Text>
                      ))}
                    </details>
                  )}
                  {l.error && (
                    <Text size="xs" c="red">
                      {l.error}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  <Group gap={4} wrap="wrap" miw={90}>
                    <Badge color={l.kind === "allow" ? "green" : "red"} variant="light" style={{ flexShrink: 0 }}>
                      {l.kind === "allow" ? t("allow") : t("block")}
                    </Badge>
                    {l.mode === "trial" && (
                      <Badge color="yellow" variant="light" style={{ flexShrink: 0 }}>
                        {t("trial")}
                      </Badge>
                    )}
                  </Group>
                </Table.Td>
                <Table.Td>
                  {l.rule_lines.toLocaleString()}
                  {h?.loaded && (
                    <Text size="xs" c="dimmed">
                      {t("{{n}} unique", { n: h.unique_rules.toLocaleString() })}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td data-testid={`hits-${l.id}`}>
                  {l.mode === "trial" || !h?.loaded ? (
                    "—"
                  ) : (
                    <>
                      {h.hits.toLocaleString()}
                      {h.hits > 0 && (
                        <Text size="xs" c="dimmed">
                          {t("{{n}} only here", { n: h.sole_hits.toLocaleString() })}
                        </Text>
                      )}
                    </>
                  )}
                </Table.Td>
                <Table.Td>{when(l.updated)}</Table.Td>
                <Table.Td>
                  <Group gap={4} justify="flex-end" wrap="nowrap">
                    {h && (
                      <Tooltip label={t("Health")}>
                        <ActionIcon variant="subtle" onClick={() => setHealthOf(l)} aria-label={t("Health")}>
                          <IconHeartbeat size={16} />
                        </ActionIcon>
                      </Tooltip>
                    )}
                    {modify && (
                      <>
                        <Tooltip label={t("Update now")}>
                          <ActionIcon variant="subtle" loading={refresh.isPending && refresh.variables === l.id} onClick={() => refresh.mutate(l.id)} aria-label={t("Update now")}>
                            <IconRefresh size={16} />
                          </ActionIcon>
                        </Tooltip>
                        <ActionIcon variant="subtle" onClick={() => edit(l)} aria-label={t("Edit")}>
                          <IconPencil size={16} />
                        </ActionIcon>
                        {can("filtering", "delete") && (
                          <ActionIcon variant="subtle" color="red" onClick={() => confirmDelete(l.name ?? l.url, () => remove.mutate(l.id))} aria-label={t("Delete")}>
                            <IconTrash size={16} />
                          </ActionIcon>
                        )}
                      </>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
              );
            })}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      {(health.data?.unreachable_nodes?.length ?? 0) > 0 && (
        <Text size="xs" c="dimmed" mt="xs">
          {t("Hits do not include {{nodes}}: not reachable.", { nodes: health.data?.unreachable_nodes?.join(", ") })}
        </Text>
      )}
      {healthOf && healthById.get(healthOf.id) && (
        <ListHealthModal
          list={healthOf}
          health={healthById.get(healthOf.id)!}
          days={days}
          lists={lists.data ?? []}
          healthOf={(id) => healthById.get(id)}
          onClose={() => setHealthOf(null)}
        />
      )}
      {lists.data?.length === 0 && (
        <Stack align="center" mt="xl" gap="xs">
          <Text c="dimmed" ta="center">
            {t("No filter lists yet.")}
          </Text>
          {modify && (
            <Button variant="light" onClick={browse}>
              {t("Browse lists")}
            </Button>
          )}
        </Stack>
      )}
      <SuspectsCard />
      <ListCatalogPicker opened={browsing} onClose={closeBrowse} lists={lists.data ?? []} onAdd={(entry, trial) => addFromCatalog.mutate({ entry, trial })} adding={addFromCatalog.isPending} />
      <Modal opened={opened} onClose={close} title={editing ? t("Edit filter list") : t("Add a filter list")} size="lg">
        <form onSubmit={form.onSubmit((v) => save.mutate(v))}>
          <Stack>
            <TextInput label={t("Name")} {...form.getInputProps("name")} />
            <TextInput
              label={t("URL or file")}
              placeholder="https://… or /etc/netronym/my-list.txt"
              description={form.values.url.includes("********") ? t("Credentials and query are hidden; leave them as they are to keep them.") : undefined}
              {...form.getInputProps("url")}
            />
            <ListInput
              label={t("Mirrors (tried in order when the URL fails)")}
              description={t("At most 4 http(s) addresses of the same list. Credentials and query are hidden like the URL's.")}
              placeholder="https://mirror.example/list.txt"
              value={form.values.mirrors}
              onChange={(mirrors) => form.setFieldValue("mirrors", mirrors)}
            />
            {form.values.mirrors.length === 0 && (
              <Checkbox
                label={t("Use the catalog's other address")}
                description={t("When the list is in the catalog, its other address is the mirror. Unticked: no mirror.")}
                checked={form.values.useCatalog}
                onChange={(e) => form.setFieldValue("useCatalog", e.currentTarget.checked)}
              />
            )}
            <SegmentedControl
              data={[
                { value: "block", label: t("Block list") },
                { value: "allow", label: t("Allowlist") },
              ]}
              value={form.values.kind}
              onChange={(v) => form.setValues({ kind: v as "block" | "allow", ...(v === "allow" ? { mode: "enforce" as const } : {}) })}
            />
            {form.values.kind === "block" && (
              <Stack gap={4}>
                <SegmentedControl
                  data={[
                    { value: "enforce", label: t("Enforce") },
                    { value: "trial", label: t("Trial") },
                  ]}
                  {...form.getInputProps("mode")}
                />
                <Text size="xs" c="dimmed">
                  {t("A trial list never blocks: it counts what it would have blocked, so you can judge it first.")}
                </Text>
              </Stack>
            )}
            <TextInput label={t("Comment")} {...form.getInputProps("comment")} />
            <NumberInput
              label={t("Stale after (days)")}
              description={t("Downloaded lists only. Empty: the default ({{n}} days); 0: never.", { n: health.data?.stale_after_days ?? 30 })}
              min={0}
              max={3650}
              allowDecimal={false}
              {...form.getInputProps("stale")}
            />
            <Switch label={t("Enabled")} {...form.getInputProps("enabled", { type: "checkbox" })} />
            <Group justify="flex-end">
              <PreviewButton
                disabled={!form.values.url.trim()}
                change={() => {
                  const body = formBody(form.values);
                  return editing ? { op: "put_list", id: editing.id, body } : { op: "add_list", body };
                }}
              />
              <Button type="submit" loading={save.isPending}>
                {editing ? t("Save") : t("Add and download")}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </>
  );
}
