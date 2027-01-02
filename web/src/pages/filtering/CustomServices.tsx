import { ActionIcon, Alert, Badge, Button, Card, Checkbox, Group, Modal, Select, Stack, Table, Text, TextInput, Textarea, Title } from "@mantine/core";
import { IconPencil, IconPlus, IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { TFunction } from "i18next";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { MAX_NAME, MAX_RULES, ruleLines, rulesProblem, validServiceId } from "../../components/customservice";
import { groupLabel } from "../../components/ServicePicker";
import { confirmDelete, showError, showSaved } from "../../components/util";

type Custom = Schemas["CustomService"];

interface Draft {
  id: string;
  name: string;
  group: string;
  rules: string;
  replace: boolean;
  /** Editing an existing definition: the id is locked. */
  existing: boolean;
}

const blank: Draft = { id: "", name: "", group: "", rules: "", replace: false, existing: false };

/** "Own", "Adds to YouTube" or "Replaces TikTok", from the catalog's service of that id. */
function kindLabel(c: Custom, catalogName: string | undefined, t: TFunction) {
  if (!catalogName) return t("Own");
  return c.replace ? t("Replaces {{name}}", { name: catalogName }) : t("Adds to {{name}}", { name: catalogName });
}

/** The services of your own (`[[filtering.service]]`): a new service, domains added to a catalog service, or a replacement of its domains. */
export function CustomServices({ disabled }: { disabled?: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const custom = useQuery({ queryKey: ["custom-services"], queryFn: () => unwrap(api.GET("/filtering/services/custom")) });
  const catalog = useQuery({ queryKey: ["services"], queryFn: () => unwrap(api.GET("/filtering/services")), staleTime: Infinity });
  const [draft, setDraft] = useState<Draft | null>(null);
  // The catalog's own services, without the ones you defined: what an id can add to or replace.
  const catalogOf = new Map((catalog.data ?? []).filter((s) => !s.custom || s.custom !== "own").map((s) => [s.id, s]));
  const groups = [...new Set([...(catalog.data ?? []).map((s) => s.group), "other"])].sort();
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["custom-services"] });
    void qc.invalidateQueries({ queryKey: ["services"] });
    void qc.invalidateQueries({ queryKey: ["global"] });
  };
  const save = useMutation({
    mutationFn: async (d: Draft) => {
      if (!d.existing) {
        // A definition made since this page loaded would be overwritten: read the current ones first.
        const now = await unwrap(api.GET("/filtering/services/custom"));
        if (now.some((c) => c.id === d.id)) throw new Error(t("A service with the id {{id}} already exists: edit it instead.", { id: d.id }));
      }
      return unwrap(
        api.PUT("/filtering/services/custom/{id}", {
          params: { path: { id: d.id } },
          body: { name: d.name.trim() || null, group: d.group || null, rules: ruleLines(d.rules), replace: d.replace },
        }),
      );
    },
    onSuccess: () => {
      setDraft(null);
      refresh();
      showSaved();
    },
    onError: showError,
  });
  const remove = useMutation({
    mutationFn: (id: string) => unwrap(api.DELETE("/filtering/services/custom/{id}", { params: { path: { id } } })),
    onSuccess: () => {
      refresh();
      showSaved();
    },
    onError: showError,
  });
  const problem = draft ? rulesProblem(draft.rules) : null;
  const count = draft ? ruleLines(draft.rules).length : 0;
  const idError = draft && !draft.existing && draft.id !== "" && !validServiceId(draft.id) ? t("Lowercase letters, digits and _ only (1 to 64)") : null;
  const base = draft ? catalogOf.get(draft.id) : undefined;
  const ok = draft !== null && validServiceId(draft.id) && count > 0 && count <= MAX_RULES && !problem && draft.name.length <= MAX_NAME;
  return (
    <Card withBorder mt="lg" data-testid="custom-services">
      <Group justify="space-between" mb="xs">
        <div>
          <Title order={4}>{t("Your services")}</Title>
          <Text size="sm" c="dimmed">
            {t("Block sites of your own as a service, or add domains to a built-in one. Policies name them like any other service.")}
          </Text>
        </div>
        {!disabled && (
          <Button leftSection={<IconPlus size={16} />} onClick={() => setDraft(blank)}>
            {t("Add a service")}
          </Button>
        )}
      </Group>
      <Table verticalSpacing="xs">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{t("Id")}</Table.Th>
            <Table.Th>{t("Name")}</Table.Th>
            <Table.Th>{t("Group")}</Table.Th>
            <Table.Th>{t("Rules")}</Table.Th>
            <Table.Th>{t("Kind")}</Table.Th>
            <Table.Th />
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {(custom.data ?? []).map((c) => {
            const built = catalogOf.get(c.id);
            return (
              <Table.Tr key={c.id}>
                <Table.Td>
                  <Text size="sm" ff="monospace">
                    {c.id}
                  </Text>
                </Table.Td>
                <Table.Td>{c.name ?? built?.name ?? c.id}</Table.Td>
                <Table.Td>{groupLabel(c.group ?? built?.group ?? "other", t)}</Table.Td>
                <Table.Td>{c.rules.length}</Table.Td>
                <Table.Td>
                  <Badge variant="light" color={built ? "violet" : "blue"}>
                    {kindLabel(c, built?.name, t)}
                  </Badge>
                </Table.Td>
                <Table.Td ta="right">
                  {!disabled && (
                    <Group gap={4} justify="flex-end" wrap="nowrap">
                      <ActionIcon
                        variant="subtle"
                        aria-label={t("Edit {{name}}", { name: c.name ?? built?.name ?? c.id })}
                        onClick={() => setDraft({ id: c.id, name: c.name ?? "", group: c.group ?? "", rules: c.rules.join("\n"), replace: !!c.replace, existing: true })}
                      >
                        <IconPencil size={16} />
                      </ActionIcon>
                      <ActionIcon variant="subtle" color="red" aria-label={t("Delete {{name}}", { name: c.name ?? built?.name ?? c.id })} onClick={() => confirmDelete(c.id, () => remove.mutate(c.id))}>
                        <IconTrash size={16} />
                      </ActionIcon>
                    </Group>
                  )}
                </Table.Td>
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>
      {custom.isSuccess && custom.data.length === 0 && (
        <Text c="dimmed" ta="center" p="md">
          {t("No services of your own yet.")}
        </Text>
      )}
      <Modal opened={draft !== null} onClose={() => setDraft(null)} title={draft?.existing ? t("Edit {{name}}", { name: draft.name || draft.id }) : t("Add a service")} size="lg">
        {draft && (
          <Stack>
            <TextInput
              label={t("Id")}
              description={t("What policies name. Use the id of a built-in service to add to it or replace it.")}
              value={draft.id}
              disabled={draft.existing}
              error={idError}
              list="custom-service-ids"
              onChange={(e) => setDraft({ ...draft, id: e.currentTarget.value })}
              data-autofocus
            />
            <datalist id="custom-service-ids">
              {[...catalogOf.keys()].map((id) => (
                <option key={id} value={id} />
              ))}
            </datalist>
            {base && (
              <Alert color="blue" variant="light">
                {draft.replace
                  ? t("{{name}} is a built-in service. Only the domains below will be blocked for it.", { name: base.name })
                  : t("{{name}} is a built-in service. The domains below are blocked in addition to its own.", { name: base.name })}
              </Alert>
            )}
            <TextInput label={t("Name")} placeholder={base?.name ?? draft.id} value={draft.name} maxLength={MAX_NAME} onChange={(e) => setDraft({ ...draft, name: e.currentTarget.value })} />
            <Select
              label={t("Group")}
              placeholder={base?.group ?? "other"}
              data={groups.map((g) => ({ value: g, label: groupLabel(g, t) }))}
              value={draft.group || null}
              clearable
              searchable
              onChange={(v) => setDraft({ ...draft, group: v ?? "" })}
            />
            <Textarea
              label={t("Domains")}
              description={t("One per line: example.com or ||example.com^. Subdomains are blocked too.")}
              minRows={6}
              autosize
              value={draft.rules}
              error={problem ? t("Line {{n}}: {{why}}", { n: problem[0], why: t(problem[1]) }) : count > MAX_RULES ? t("At most {{n}} domains", { n: MAX_RULES }) : null}
              onChange={(e) => setDraft({ ...draft, rules: e.currentTarget.value })}
            />
            {base && (
              <Checkbox
                label={t("Replace the built-in service's domains")}
                description={t("Only your domains are blocked for it. This can block less than the built-in service does.")}
                checked={draft.replace}
                onChange={(e) => setDraft({ ...draft, replace: e.currentTarget.checked })}
              />
            )}
            <Group justify="flex-end">
              <Button variant="default" onClick={() => setDraft(null)}>
                {t("Cancel")}
              </Button>
              <Button disabled={!ok} loading={save.isPending} onClick={() => save.mutate({ ...draft, replace: base ? draft.replace : false })}>
                {t("Save")}
              </Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </Card>
  );
}
