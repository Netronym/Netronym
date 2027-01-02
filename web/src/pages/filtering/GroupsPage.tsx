import { Badge, Button, Center, Loader, Card, Drawer, Group, MultiSelect, SimpleGrid, Stack, Switch, Text, Textarea, TextInput } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link } from "react-router";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { EditConflict, applyPatch, etagOf, mergePatch, patchWithRetry } from "../../components/patch";
import { PauseControl } from "../../components/pause";
import { useAuth } from "../../auth";
import { ObjectId } from "../../components/ObjectId";
import { useLevelCounts } from "../../components/levelcounts";
import { PageHeader } from "../../components/PageHeader";
import { PolicyEditor, cleanPolicy, type Policy } from "../../components/PolicyEditor";
import { PreviewButton } from "../../components/PreviewButton";
import { queryLogLink } from "../../components/querylinks";
import { confirmDelete, showError, showSaved, showWarning } from "../../components/util";
import { ListInput } from "../../components/ListInput";
import { classOptions, type DeviceClass } from "../../components/device";

type GroupConfig = Schemas["GroupConfig"];

/** The policy fields of a group or client (everything but its own identity fields). */
export function policyOf<T extends Policy>(c: T): Policy {
  const { id: _id, name: _n, networks: _w, ids: _i, group: _g, tags: _t, enabled: _e, comment: _c, paused_until: _p, kind: _k, device_classes: _d, ...rest } = c as T & Record<string, unknown>;
  return rest as Policy;
}

/** What Save sends for a group: the editable fields, without empty lists. */
export function groupBody(g: GroupConfig): Record<string, unknown> {
  return {
    ...cleanPolicy(policyOf(g)),
    name: g.name.trim(),
    networks: g.networks?.length ? g.networks : undefined,
    tags: g.tags?.length ? g.tags : undefined,
    device_classes: g.device_classes?.length ? g.device_classes : undefined,
    enabled: g.enabled !== false,
    comment: g.comment?.trim() || undefined,
  };
}

export function policySummary(p: Policy, t: TFunction): string[] {
  const out: string[] = [];
  if (p.filtering === false) out.push(t("filtering off"));
  if (p.lists) out.push(t("{{count}} lists", { count: p.lists.length, defaultValue_one: "{{count}} list" }));
  if (p.rules?.length) out.push(t("{{count}} rules", { count: p.rules.length, defaultValue_one: "{{count}} rule" }));
  if (p.blocking_mode) out.push(p.blocking_mode.mode);
  if (p.blocked_services) out.push(p.blocked_services.ids?.length ? t("{{count}} services blocked", { count: p.blocked_services.ids.length, defaultValue_one: "{{count}} service blocked" }) : t("no services blocked"));
  if (p.safe_search?.enabled) out.push(t("safe search"));
  if (p.upstreams?.length) out.push(t("own upstreams"));
  return out;
}

export function GroupsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const groups = useQuery({ queryKey: ["groups"], queryFn: () => unwrap(api.GET("/filtering/groups")) });
  const global = useQuery({ queryKey: ["global"], queryFn: () => unwrap(api.GET("/filtering/global")) });
  const counts = useLevelCounts();
  const countOf = new Map((counts.data?.groups ?? []).map((c) => [c.id, c]));
  const [opened, { open, close }] = useDisclosure();
  const [original, setOriginal] = useState<string | null>(null);
  const [draft, setDraft] = useState<GroupConfig>({ name: "" });
  // What the drawer was opened with (as Save would send it) and its tag, for saving a diff.
  const [base, setBase] = useState<Record<string, unknown> | null>(null);
  const [etag, setEtag] = useState<string | null>(null);
  // True from opening an editor until its GET returns: the form is not shown, so nothing is typed into a stale draft.
  const [loading, setLoading] = useState(false);
  const editSeq = useRef(0);
  const closeEditor = () => {
    editSeq.current += 1;
    setLoading(false);
    close();
  };
  const readGroup = async (name: string) => {
    const r = await api.GET("/filtering/groups/{name}", { params: { path: { name } } });
    const raw = await unwrap(Promise.resolve(r));
    return { raw, value: groupBody(raw), etag: etagOf(r) };
  };
  const save = useMutation({
    mutationFn: async (g: GroupConfig) => {
      if (!original) return unwrap(api.POST("/filtering/groups", { body: groupBody(g) as GroupConfig }));
      return patchWithRetry({
        base: base ?? {},
        next: groupBody(g),
        etag,
        send: (patch, tag) =>
          api.PATCH("/filtering/groups/{name}", {
            params: { path: { name: original }, header: tag ? { "If-Match": tag } : undefined },
            body: patch as never,
          }),
        reread: () => readGroup(original),
      });
    },
    onSuccess: (saved) => {
      closeEditor();
      void qc.invalidateQueries({ queryKey: ["groups"] });
      void qc.invalidateQueries({ queryKey: ["clients"] });
      // null: nothing was changed, so nothing was sent.
      if (saved !== null) showSaved();
    },
    onError: (e) => {
      if (e instanceof EditConflict) {
        setBase(e.base);
        setEtag(e.etag);
        setDraft(applyPatch(e.fresh as GroupConfig, e.patch));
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
      unwrap(api.POST("/filtering/groups/{name}/pause", { params: { path: { name: v.name } }, body: { minutes: v.minutes } })),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["groups"] });
    },
    onError: showError,
  });
  const remove = useMutation({
    mutationFn: (name: string) => unwrap(api.DELETE("/filtering/groups/{name}", { params: { path: { name } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["groups"] }),
    onError: showError,
  });
  const edit = async (g: GroupConfig | null) => {
    if (!g) {
      editSeq.current += 1;
      setLoading(false);
      setOriginal(null);
      setBase(null);
      setEtag(null);
      setDraft({ name: "", networks: [] });
      open();
      return;
    }
    // The list may be stale: edit what the server has now, showing a loader until it arrives.
    const seq = ++editSeq.current;
    setOriginal(g.name);
    setBase(null);
    setEtag(null);
    setDraft({ name: g.name });
    setLoading(true);
    open();
    try {
      const fresh = await readGroup(g.name);
      if (seq !== editSeq.current) return;
      setBase(fresh.value);
      setEtag(fresh.etag);
      setDraft(fresh.raw);
      setLoading(false);
    } catch (e) {
      if (seq !== editSeq.current) return;
      closeEditor();
      showError(e);
    }
  };
  const modify = can("filtering", "modify");
  // What Save would send, as a preview change; null when there is nothing to send.
  const previewChange = (): Schemas["PreviewChange"] | null => {
    if (!original) return { op: "add_group", body: groupBody(draft) as GroupConfig };
    const patch = mergePatch(base ?? {}, groupBody(draft));
    return Object.keys(patch).length ? { op: "patch_group", name: original, patch: patch as never } : null;
  };
  return (
    <>
      <PageHeader
        title={t("Groups")}
        description={t("Settings for a set of clients: by network (192.168.50.0/24) or by assigning persistent clients. A group's settings override the global ones.")}
        actions={modify && <Button onClick={() => void edit(null)}>{t("Add a group")}</Button>}
      />
      <SimpleGrid cols={{ base: 1, sm: 2, lg: 3 }}>
        {(groups.data ?? []).map((g) => (
          <Card key={g.name} withBorder padding="md" opacity={g.enabled === false ? 0.6 : 1}>
            <Group justify="space-between" mb={4}>
              <Group gap={6}>
                <Text fw={600}>{g.name}</Text>
                {g.enabled === false && (
                  <Badge color="gray" size="sm">
                    {t("disabled")}
                  </Badge>
                )}
              </Group>
              <Group gap={4}>
                {can("logs") && (
                  <Button component={Link} to={queryLogLink({ group: g.name })} size="compact-xs" variant="subtle" aria-label={t("Show the queries of {{name}}", { name: g.name })}>
                    {t("Queries")}
                  </Button>
                )}
                <PauseControl
                  name={g.name}
                  pausedUntil={g.paused_until}
                  canModify={modify}
                  loading={pause.isPending && pause.variables?.name === g.name}
                  onPause={(minutes) => pause.mutate({ name: g.name, minutes })}
                />
                {modify && (
                  <Button size="compact-xs" variant="light" onClick={() => void edit(g)}>
                    {t("Edit")}
                  </Button>
                )}
                {can("filtering", "delete") && (
                  <Button size="compact-xs" variant="subtle" color="red" onClick={() => confirmDelete(g.name, () => remove.mutate(g.name))}>
                    {t("Delete")}
                  </Button>
                )}
              </Group>
            </Group>
            <Text size="xs" c="dimmed" mb={6}>
              {(g.networks ?? []).join(", ") || t("no networks (clients assigned by name)")}
            </Text>
            {counts.data && (
              <Text size="xs" mb={6} data-testid="group-counts">
                {t("Queries (24 h)")}: {(countOf.get(g.id ?? "")?.queries ?? 0).toLocaleString()} · {t("Blocked (24 h)")}: {(countOf.get(g.id ?? "")?.blocked ?? 0).toLocaleString()}
              </Text>
            )}
            {g.comment && (
              <Text size="xs" mb={6}>
                {g.comment}
              </Text>
            )}
            <Group gap={4}>
              {policySummary(policyOf(g), t).map((s) => (
                <Badge key={s} variant="light" size="sm">
                  {s}
                </Badge>
              ))}
              {(g.tags ?? []).map((tag) => (
                <Badge key={tag} variant="outline" size="sm">
                  ctag:{tag}
                </Badge>
              ))}
            </Group>
          </Card>
        ))}
      </SimpleGrid>
      {groups.data?.length === 0 && (
        <Text c="dimmed" ta="center" mt="xl">
          {t("No groups yet. Without groups, every client uses the global settings.")}
        </Text>
      )}
      <Drawer opened={opened} onClose={closeEditor} position="right" size="lg" title={original ? t("Edit group {{name}}", { name: original }) : t("Add a group")}>
        {loading ? (
          <Center py="xl">
            <Loader aria-label={t("Loading")} />
          </Center>
        ) : (
          <Stack>
            {original && can("logs") && (
              <Button component={Link} to={queryLogLink({ group: original })} size="compact-xs" variant="light" aria-label={t("Show the queries of {{name}}", { name: original })}>
                {t("Queries")}
              </Button>
            )}
            {original && <ObjectId id={groups.data?.find((x) => x.name === original)?.id} />}
            <TextInput label={t("Name")} required value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.currentTarget.value })} />
            <Switch
              label={t("Enabled")}
              description={t("A disabled group is ignored: its networks and clients use the global settings")}
              checked={draft.enabled !== false}
              onChange={(e) => setDraft({ ...draft, enabled: e.currentTarget.checked })}
            />
            <Textarea label={t("Comment")} autosize minRows={1} value={draft.comment ?? ""} onChange={(e) => setDraft({ ...draft, comment: e.currentTarget.value })} />
            <ListInput sort
              label={t("Networks")}
              description={t("Clients in these networks belong to the group unless configured otherwise")}
              placeholder="192.168.50.0/24"
              value={draft.networks ?? []}
              onChange={(networks) => setDraft({ ...draft, networks })}
            />
            <ListInput sort label={t("Tags")} description={t("For $ctag rules")} value={draft.tags ?? []} onChange={(tags) => setDraft({ ...draft, tags })} />
            <MultiSelect
              label={t("Suggest for device types")}
              description={t("Devices recognised as these kinds get this group suggested. Nothing is moved automatically.")}
              data={classOptions(t)}
              value={draft.device_classes ?? []}
              onChange={(device_classes) => setDraft({ ...draft, device_classes: device_classes as DeviceClass[] })}
              searchable
              clearable
            />
            <PolicyEditor
              parents={global.data ? [{ policy: global.data, source: t("global") }] : []}
              value={policyOf(draft)}
              onChange={(p) => setDraft({ name: draft.name, networks: draft.networks, tags: draft.tags, device_classes: draft.device_classes, enabled: draft.enabled, comment: draft.comment, ...p })} />
            <Group justify="flex-end" mt="md">
              <Button variant="default" onClick={closeEditor}>
                {t("Cancel")}
              </Button>
              <PreviewButton disabled={!draft.name.trim()} change={previewChange} />
              <Button loading={save.isPending} disabled={!draft.name.trim()} onClick={() => save.mutate(draft)}>
                {t("Save")}
              </Button>
            </Group>
          </Stack>
        )}
      </Drawer>
    </>
  );
}
