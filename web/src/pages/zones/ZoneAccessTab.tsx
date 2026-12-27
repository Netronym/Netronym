import { ActionIcon, Alert, Badge, Button, Card, Group, Select, Stack, Switch, Table, Text } from "@mantine/core";
import { IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../../api/client";
import { AccessChecks, type Access } from "../../components/AccessChecks";
import { showError, showSaved } from "../../components/util";

interface Entry {
  kind: "user" | "role";
  name: string;
  access: Access[];
}

/** Who may view, modify and delete in one zone (instead of the Zones section permissions). */
export function ZoneAccessTab({ zone, editable }: { zone: string; editable: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const access = useQuery({
    queryKey: ["zone-access", zone],
    queryFn: () => unwrap(api.GET("/zones/{zone}/access", { params: { path: { zone } } })),
  });
  const users = useQuery({ queryKey: ["admin", "users"], queryFn: () => unwrap(api.GET("/admin/users")) });
  const roles = useQuery({ queryKey: ["admin", "roles"], queryFn: () => unwrap(api.GET("/admin/roles")) });
  const [own, setOwn] = useState(false);
  const [entries, setEntries] = useState<Entry[]>([]);
  const [adding, setAdding] = useState<string | null>(null);

  useEffect(() => {
    const a = access.data?.access;
    setOwn(!!a);
    setEntries(
      a
        ? [
            ...Object.entries(a.users as Record<string, Access[]>).map(([name, acc]) => ({ kind: "user" as const, name, access: acc })),
            ...Object.entries(a.groups as Record<string, Access[]>).map(([name, acc]) => ({ kind: "role" as const, name, access: acc })),
          ]
        : [],
    );
  }, [access.data]);

  const save = useMutation({
    mutationFn: () => {
      const pick = (k: Entry["kind"]) => Object.fromEntries(entries.filter((e) => e.kind === k).map((e) => [e.name, e.access]));
      return unwrap(
        api.PUT("/zones/{zone}/access", {
          params: { path: { zone } },
          body: { access: own ? { users: pick("user"), groups: pick("role") } : null },
        }),
      );
    },
    onSuccess: () => {
      showSaved();
      void qc.invalidateQueries({ queryKey: ["zone-access", zone] });
      void qc.invalidateQueries({ queryKey: ["zone", zone] });
    },
    onError: showError,
  });

  const taken = new Set(entries.map((e) => `${e.kind}:${e.name}`));
  const choices = [
    {
      group: t("Users"),
      items: (users.data ?? []).map((u) => ({ value: `user:${u.username}`, label: u.username })).filter((c) => !taken.has(c.value)),
    },
    {
      group: t("Roles"),
      items: (roles.data ?? [])
        .filter((r) => r.name !== "Administrators")
        .map((r) => ({ value: `role:${r.name}`, label: r.name }))
        .filter((c) => !taken.has(c.value)),
    },
  ].filter((g) => g.items.length > 0);

  const add = () => {
    if (!adding) return;
    const [kind, ...rest] = adding.split(":");
    setEntries([...entries, { kind: kind as Entry["kind"], name: rest.join(":"), access: ["view"] }]);
    setAdding(null);
  };

  return (
    <Card withBorder padding="lg">
      <Stack>
        <Text size="sm" c="dimmed">
          {t("Without an access list, the Zones permissions of each user's roles apply. With one, only the users and roles listed may use this zone. Administrators always may.")}
        </Text>
        <Switch
          label={t("Use an access list for this zone")}
          checked={own}
          disabled={!editable}
          onChange={(e) => setOwn(e.currentTarget.checked)}
        />
        {own && (
          <>
            {entries.length === 0 && <Alert color="yellow">{t("Nobody but Administrators may use this zone.")}</Alert>}
            {entries.length > 0 && (
              <Table>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>{t("User or role")}</Table.Th>
                    <Table.Th>
                      <Group gap="md" wrap="nowrap">
                        <Text size="xs" w={20} ta="center">
                          {t("View")}
                        </Text>
                        <Text size="xs" w={20} ta="center">
                          {t("Modify")}
                        </Text>
                        <Text size="xs" w={20} ta="center">
                          {t("Delete")}
                        </Text>
                      </Group>
                    </Table.Th>
                    <Table.Th />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {entries.map((e, i) => (
                    <Table.Tr key={`${e.kind}:${e.name}`}>
                      <Table.Td>
                        <Group gap={6}>
                          <Badge variant="light" color={e.kind === "user" ? "blue" : "grape"}>
                            {e.kind === "user" ? t("user") : t("role")}
                          </Badge>
                          {e.name}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <AccessChecks
                          label={e.name}
                          value={e.access}
                          disabled={!editable}
                          onChange={(v) => setEntries(entries.map((x, j) => (j === i ? { ...x, access: v } : x)))}
                        />
                      </Table.Td>
                      <Table.Td>
                        {editable && (
                          <ActionIcon variant="subtle" color="red" aria-label={t("Remove {{name}}", { name: e.name })} onClick={() => setEntries(entries.filter((_, j) => j !== i))}>
                            <IconTrash size={16} />
                          </ActionIcon>
                        )}
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
            {editable && (
              <Group align="flex-end">
                <Select label={t("Add a user or role")} data={choices} value={adding} onChange={setAdding} searchable w={280} />
                <Button variant="default" onClick={add} disabled={!adding}>
                  {t("Add")}
                </Button>
              </Group>
            )}
          </>
        )}
        {editable && (
          <Group>
            <Button onClick={() => save.mutate()} loading={save.isPending}>
              {t("Save access")}
            </Button>
          </Group>
        )}
      </Stack>
    </Card>
  );
}
