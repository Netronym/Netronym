import { Badge, Button, Card, Group, Modal, SimpleGrid, Stack, Table, Text, TextInput, Title } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { AccessChecks, type Access } from "../../components/AccessChecks";
import { PageHeader } from "../../components/PageHeader";
import { confirmDelete, showError, showSaved } from "../../components/util";

type Role = Schemas["RoleInfo"];
type Perms = Record<string, Access[]>;

export function useSectionNames(): [string, string][] {
  const { t } = useTranslation();
  return [
    ["dashboard", t("Dashboard")],
    ["zones", t("Zones")],
    ["cache", t("Cache")],
    ["filtering", t("Filtering")],
    ["apps", t("Record types (DNS apps)")],
    ["dns_client", t("DNS client")],
    ["settings", t("Settings")],
    ["dhcp", t("DHCP")],
    ["administration", t("Administration")],
    ["logs", t("Logs")],
  ];
}

function RoleModal({ role, onClose }: { role: Role | "new"; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const sections = useSectionNames();
  const isNew = role === "new";
  const [name, setName] = useState(isNew ? "" : role.name);
  const [description, setDescription] = useState(isNew ? "" : role.description);
  const [perms, setPerms] = useState<Perms>(isNew ? {} : (role.permissions as Perms));
  const save = useMutation({
    mutationFn: () => {
      const permissions = Object.fromEntries(Object.entries(perms).filter(([, v]) => v.length > 0));
      if (isNew) return unwrap(api.POST("/admin/roles", { body: { name: name.trim(), description, permissions } }));
      return unwrap(
        api.PATCH("/admin/roles/{name}", {
          params: { path: { name: role.name } },
          body: { name: role.builtin ? null : name.trim(), description, permissions },
        }),
      );
    },
    onSuccess: () => {
      showSaved();
      void qc.invalidateQueries({ queryKey: ["admin"] });
      onClose();
    },
    onError: showError,
  });
  return (
    <Modal opened onClose={onClose} title={isNew ? t("New role") : t("Edit {{name}}", { name: role.name })} size="lg">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <Stack>
          <TextInput label={t("Name")} required disabled={!isNew && role.builtin} value={name} onChange={(e) => setName(e.currentTarget.value)} />
          <TextInput label={t("Description")} value={description} onChange={(e) => setDescription(e.currentTarget.value)} />
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Section")}</Table.Th>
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
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {sections.map(([key, label]) => (
                <Table.Tr key={key}>
                  <Table.Td>{label}</Table.Td>
                  <Table.Td>
                    <AccessChecks label={label} value={perms[key] ?? []} onChange={(v) => setPerms({ ...perms, [key]: v })} />
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              {t("Cancel")}
            </Button>
            <Button type="submit" loading={save.isPending} disabled={!name.trim()}>
              {isNew ? t("Create") : t("Save")}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

export function RolesPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const sections = useSectionNames();
  const roles = useQuery({ queryKey: ["admin", "roles"], queryFn: () => unwrap(api.GET("/admin/roles")) });
  const [editing, setEditing] = useState<Role | "new" | null>(null);
  const remove = useMutation({
    mutationFn: (name: string) => unwrap(api.DELETE("/admin/roles/{name}", { params: { path: { name } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["admin"] }),
    onError: showError,
  });
  const label = (k: string) => sections.find(([s]) => s === k)?.[1] ?? k;
  return (
    <>
      <PageHeader
        title={t("Roles")}
        description={t("What members may do in each section. Every user is in Everyone; a user gets the access of all their roles.")}
        actions={can("administration", "modify") && <Button onClick={() => setEditing("new")}>{t("New role")}</Button>}
      />
      <SimpleGrid cols={{ base: 1, md: 2 }}>
        {(roles.data ?? []).map((r) => (
          <Card key={r.name} withBorder padding="lg" data-testid={`role-${r.name}`}>
            <Group justify="space-between" mb={4}>
              <Group gap={6}>
                <Title order={4}>{r.name}</Title>
                {r.builtin && (
                  <Badge variant="light" color="gray">
                    {t("built in")}
                  </Badge>
                )}
              </Group>
              <Group gap={4}>
                {can("administration", "modify") && r.name !== "Administrators" && (
                  <Button size="xs" variant="subtle" onClick={() => setEditing(r)}>
                    {t("Edit")}
                  </Button>
                )}
                {can("administration", "delete") && r.name !== "Administrators" && r.name !== "Everyone" && (
                  <Button size="xs" variant="subtle" color="red" onClick={() => confirmDelete(r.name, () => remove.mutate(r.name))}>
                    {t("Delete")}
                  </Button>
                )}
              </Group>
            </Group>
            <Text size="sm" c="dimmed" mb="sm">
              {r.description}
            </Text>
            <Stack gap={4}>
              {Object.entries(r.permissions as Perms).map(([s, a]) => (
                <Group key={s} gap={6}>
                  <Text size="sm" w={120}>
                    {label(s)}
                  </Text>
                  {a.map((x) => (
                    <Badge key={x} size="sm" variant="outline">
                      {t(x)}
                    </Badge>
                  ))}
                </Group>
              ))}
            </Stack>
            <Text size="xs" c="dimmed" mt="sm">
              {r.name === "Everyone" ? t("All users") : r.members.length ? t("Members: {{list}}", { list: r.members.join(", ") }) : t("No members")}
            </Text>
          </Card>
        ))}
      </SimpleGrid>
      {editing && <RoleModal role={editing} onClose={() => setEditing(null)} />}
    </>
  );
}
