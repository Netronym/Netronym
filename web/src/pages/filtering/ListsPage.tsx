import { ActionIcon, Badge, Button, Group, Modal, Popover, SegmentedControl, Stack, Switch, Table, Text, TextInput, Tooltip } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { IconPencil, IconRefresh, IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { PreviewButton } from "../../components/PreviewButton";
import { listLabel } from "../../components/FilterListPicker";
import { listUpdateBody } from "../../components/lists";
import { SuspectsCard } from "../../components/SuspectsCard";
import { confirmDelete, showError, showSaved, when } from "../../components/util";

type List = Schemas["ListInfo"];

// A few well-known lists to start from (AdGuard's HostlistsRegistry).
const SUGGESTED = [
  { name: "AdGuard DNS filter", url: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt" },
  { name: "OISD Small", url: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_5.txt" },
  { name: "HaGeZi's Pro Blocklist", url: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_48.txt" },
  { name: "Steven Black's List", url: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_33.txt" },
];

/** Lists whose URL (scheme and host in any case), kind and mode another list has already. */
export function duplicateCount(lists: { url: string; kind?: string | null; mode?: string | null }[]): number {
  const key = (u: string) => {
    const t = u.trim();
    try {
      const p = new URL(t);
      return /^https?:$/.test(p.protocol) ? p.toString() : t;
    } catch {
      return t;
    }
  };
  const seen = new Set<string>();
  let n = 0;
  for (const l of lists) {
    const k = `${l.kind ?? "block"} ${l.mode ?? "enforce"} ${key(l.url)}`;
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
  const [editing, setEditing] = useState<List | null>(null);
  const [params, setParams] = useSearchParams();
  const failedOnly = params.get("failed") === "1";
  const failedCount = (lists.data ?? []).filter((l) => l.error).length;
  const shown = (lists.data ?? []).filter((l) => !failedOnly || l.error);
  const trial = useQuery({
    queryKey: ["lists-trial"],
    queryFn: () => unwrap(api.GET("/filtering/lists/trial")),
    enabled: (lists.data ?? []).some((l) => l.mode === "trial"),
    refetchInterval: 30_000,
  });
  const form = useForm({
    initialValues: { name: "", url: "", kind: "block" as "block" | "allow", mode: "enforce" as "enforce" | "trial", enabled: true, comment: "" },
    validate: { url: (v) => (v.trim() ? null : t("Enter a URL or a file path")) },
  });
  const changed = () => {
    void qc.invalidateQueries({ queryKey: ["lists"] });
    void qc.invalidateQueries({ queryKey: ["lists-trial"] });
    void qc.invalidateQueries({ queryKey: ["filtering"] });
  };
  const formBody = (v: typeof form.values) => ({
    name: v.name.trim() || null,
    url: v.url.trim(),
    kind: v.kind,
    mode: v.kind === "allow" ? ("enforce" as const) : v.mode,
    enabled: v.enabled,
    comment: v.comment.trim() || null,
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
        ? { name: l.name ?? "", url: l.url, kind: l.kind ?? "block", mode: l.mode ?? "enforce", enabled: l.enabled ?? true, comment: l.comment ?? "" }
        : { name: "", url: "", kind: "block", mode: "enforce", enabled: true, comment: "" },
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
              <Button onClick={() => edit(null)}>{t("Add a list")}</Button>
            </>
          )
        }
      />
      {(failedCount > 0 || failedOnly) && (
        <SegmentedControl
          mb="sm"
          value={failedOnly ? "failed" : "all"}
          onChange={(v) => setParams(v === "failed" ? { failed: "1" } : {}, { replace: true })}
          data={[
            { value: "all", label: t("All ({{n}})", { n: lists.data?.length ?? 0 }) },
            { value: "failed", label: t("Failed ({{n}})", { n: failedCount }) },
          ]}
        />
      )}
      <Table.ScrollContainer minWidth={760}>
        <Table striped highlightOnHover>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("On")}</Table.Th>
              <Table.Th>{t("Name")}</Table.Th>
              <Table.Th>{t("Kind")}</Table.Th>
              <Table.Th>{t("Rules")}</Table.Th>
              <Table.Th>{t("Updated")}</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {shown.map((l) => (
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
                  {l.mode === "trial" && <TrialStats
                      stats={stats.get(l.id)}
                      onEnforce={modify ? () => enforce.mutate(l) : undefined}
                      previewEnforce={modify ? () => ({ op: "put_list", id: l.id, body: listUpdateBody(l, { mode: "enforce" }) }) : undefined}
                      enforcing={enforce.isPending && enforce.variables?.id === l.id} />}
                  {l.error && (
                    <Text size="xs" c="red">
                      {l.error}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  <Group gap={4} wrap="nowrap">
                    <Badge color={l.kind === "allow" ? "green" : "red"} variant="light">
                      {l.kind === "allow" ? t("allow") : t("block")}
                    </Badge>
                    {l.mode === "trial" && (
                      <Badge color="yellow" variant="light">
                        {t("trial")}
                      </Badge>
                    )}
                  </Group>
                </Table.Td>
                <Table.Td>{l.rule_lines.toLocaleString()}</Table.Td>
                <Table.Td>{when(l.updated)}</Table.Td>
                <Table.Td>
                  {modify && (
                    <Group gap={4} justify="flex-end" wrap="nowrap">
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
                    </Group>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      {lists.data?.length === 0 && (
        <Text c="dimmed" ta="center" mt="xl">
          {t("No filter lists yet.")}
        </Text>
      )}
      <SuspectsCard />
      <Modal opened={opened} onClose={close} title={editing ? t("Edit filter list") : t("Add a filter list")} size="lg">
        <form onSubmit={form.onSubmit((v) => save.mutate(v))}>
          <Stack>
            {!editing && (
              <Group gap="xs">
                {SUGGESTED.map((s) => (
                  <Button key={s.url} size="compact-xs" variant="light" onClick={() => form.setValues({ name: s.name, url: s.url })}>
                    {s.name}
                  </Button>
                ))}
              </Group>
            )}
            <TextInput label={t("Name")} {...form.getInputProps("name")} />
            <TextInput label={t("URL or file")} placeholder="https://… or /etc/netronym/my-list.txt" {...form.getInputProps("url")} />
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
