import { Badge, Button, Card, Drawer, Group, SimpleGrid, Stack, Switch, Text, Textarea, TextInput } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { PolicyEditor, cleanPolicy, type Policy } from "../../components/PolicyEditor";
import { confirmDelete, showError, showSaved } from "../../components/util";
import { ListInput } from "../../components/ListInput";

type GroupConfig = Schemas["GroupConfig"];

/** The policy fields of a group or client (everything but its own identity fields). */
export function policyOf<T extends Policy>(c: T): Policy {
  const { name: _n, networks: _w, ids: _i, group: _g, tags: _t, enabled: _e, comment: _c, ...rest } = c as T & Record<string, unknown>;
  return rest as Policy;
}

export function policySummary(p: Policy, t: TFunction): string[] {
  const out: string[] = [];
  if (p.filtering === false) out.push(t("filtering off"));
  if (p.lists) out.push(t("{{n}} lists", { n: p.lists.length }));
  if (p.rules?.length) out.push(t("{{n}} rules", { n: p.rules.length }));
  if (p.blocking_mode) out.push(p.blocking_mode.mode);
  if (p.blocked_services) out.push(p.blocked_services.ids?.length ? t("{{n}} services blocked", { n: p.blocked_services.ids.length }) : t("no services blocked"));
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
  const [opened, { open, close }] = useDisclosure();
  const [original, setOriginal] = useState<string | null>(null);
  const [draft, setDraft] = useState<GroupConfig>({ name: "" });
  const save = useMutation({
    mutationFn: (g: GroupConfig) =>
      original
        ? unwrap(api.PUT("/filtering/groups/{name}", { params: { path: { name: original } }, body: g }))
        : unwrap(api.POST("/filtering/groups", { body: g })),
    onSuccess: () => {
      close();
      void qc.invalidateQueries({ queryKey: ["groups"] });
      void qc.invalidateQueries({ queryKey: ["clients"] });
      showSaved();
    },
    onError: showError,
  });
  const remove = useMutation({
    mutationFn: (name: string) => unwrap(api.DELETE("/filtering/groups/{name}", { params: { path: { name } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["groups"] }),
    onError: showError,
  });
  const edit = (g: GroupConfig | null) => {
    setOriginal(g?.name ?? null);
    setDraft(g ?? { name: "", networks: [] });
    open();
  };
  const modify = can("filtering", "modify");
  return (
    <>
      <PageHeader
        title={t("Groups")}
        description={t("Settings for a set of clients: by network (192.168.50.0/24) or by assigning persistent clients. A group's settings override the global ones.")}
        actions={modify && <Button onClick={() => edit(null)}>{t("Add a group")}</Button>}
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
                {modify && (
                  <Button size="compact-xs" variant="light" onClick={() => edit(g)}>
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
      <Drawer opened={opened} onClose={close} position="right" size="lg" title={original ? t("Edit group {{name}}", { name: original }) : t("Add a group")}>
        <Stack>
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
          <PolicyEditor
            parents={global.data ? [{ policy: global.data, source: t("global") }] : []}
            value={policyOf(draft)}
            onChange={(p) => setDraft({ name: draft.name, networks: draft.networks, tags: draft.tags, enabled: draft.enabled, comment: draft.comment, ...p })} />
          <Group justify="flex-end" mt="md">
            <Button variant="default" onClick={close}>
              {t("Cancel")}
            </Button>
            <Button loading={save.isPending} disabled={!draft.name.trim()} onClick={() => save.mutate({ ...cleanPolicy(policyOf(draft)), name: draft.name.trim(), networks: draft.networks, tags: draft.tags, enabled: draft.enabled !== false, comment: draft.comment?.trim() || undefined })}>
              {t("Save")}
            </Button>
          </Group>
        </Stack>
      </Drawer>
    </>
  );
}
