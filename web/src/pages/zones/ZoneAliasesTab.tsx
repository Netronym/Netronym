// Zones → Aliases: names under an alias are answered with the records of another zone
// (`[[zone_aliases.alias]]` in netronym.toml, through GET/PUT /zone-aliases).
import { ActionIcon, Button, Card, Group, Stack, Switch, Table, Text, TextInput } from "@mantine/core";
import { IconPlus, IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { showError, showSaved } from "../../components/util";

type Alias = Schemas["ZoneAlias"];

export function ZoneAliasesTab() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const modify = can("zones", "modify");
  const aliases = useQuery({ queryKey: ["zone-aliases"], queryFn: () => unwrap(api.GET("/zone-aliases")) });
  const [rows, setRows] = useState<Alias[]>([]);
  useEffect(() => {
    if (aliases.data) setRows(aliases.data);
  }, [aliases.data]);
  const save = useMutation({
    mutationFn: () => unwrap(api.PUT("/zone-aliases", { body: rows.map((r) => ({ name: r.name.trim(), zone: r.zone.trim(), ...(r.enabled === false ? { enabled: false } : {}) })) })),
    onSuccess: (list) => {
      qc.setQueryData(["zone-aliases"], list);
      showSaved(t("Aliases saved"));
    },
    onError: showError,
  });
  const set = (i: number, p: Partial<Alias>) => setRows(rows.map((r, j) => (j === i ? { ...r, ...p } : r)));
  const names = rows.map((r) => r.name.trim().toLowerCase());
  const invalid = rows.some((r, i) => !r.name.trim() || !r.zone.trim() || names.indexOf(r.name.trim().toLowerCase()) !== i);
  return (
    <Stack maw={900}>
      <Text size="sm" c="dimmed">
        {t("Names under an alias get the answers of the zone it stands for, renamed into the alias. The zone can be hosted here or anywhere the server can resolve.")}
      </Text>
      <Card withBorder padding="sm">
        <Table verticalSpacing={4}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Alias")}</Table.Th>
              <Table.Th>{t("Answered from zone")}</Table.Th>
              <Table.Th>{t("Enabled")}</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {rows.map((r, i) => (
              <Table.Tr key={i}>
                <Table.Td>
                  <TextInput aria-label={t("Alias")} placeholder="example.net" disabled={!modify} value={r.name} error={r.name.trim() && names.indexOf(r.name.trim().toLowerCase()) !== i ? t("Listed twice") : undefined} onChange={(e) => set(i, { name: e.currentTarget.value })} />
                </Table.Td>
                <Table.Td>
                  <TextInput aria-label={t("Answered from zone")} placeholder="example.com" disabled={!modify} value={r.zone} onChange={(e) => set(i, { zone: e.currentTarget.value })} />
                </Table.Td>
                <Table.Td>
                  <Switch aria-label={t("Enabled")} disabled={!modify} checked={r.enabled !== false} onChange={(e) => set(i, { enabled: e.currentTarget.checked })} />
                </Table.Td>
                <Table.Td>
                  {modify && (
                    <ActionIcon variant="subtle" color="red" aria-label={t("Remove alias {{name}}", { name: r.name })} onClick={() => setRows(rows.filter((_, j) => j !== i))}>
                      <IconTrash size={16} />
                    </ActionIcon>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        {modify && (
          <Group mt="xs">
            <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => setRows([...rows, { name: "", zone: "", enabled: true }])}>
              {t("Add an alias")}
            </Button>
          </Group>
        )}
      </Card>
      {modify && (
        <Group>
          <Button loading={save.isPending} disabled={invalid} onClick={() => save.mutate()}>
            {t("Save")}
          </Button>
        </Group>
      )}
    </Stack>
  );
}
