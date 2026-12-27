import { Badge, Button, Group, Modal, MultiSelect, NumberInput, PasswordInput, Stack, Switch, Table, Text, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { NewTokenModal } from "../../components/NewTokenModal";
import { confirmDelete, showError, showSaved, when } from "../../components/util";

type User = Schemas["UserInfo"];

interface Values {
  username: string;
  display_name: string;
  password: string;
  groups: string[];
  disabled: boolean;
  session_timeout_secs: number | string;
  reset_totp: boolean;
}

function UserModal({ user, roles, onClose }: { user: User | "new"; roles: string[]; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { session } = useAuth();
  const isNew = user === "new";
  const self = !isNew && user.username === session?.username;
  const form = useForm<Values>({
    initialValues: isNew
      ? { username: "", display_name: "", password: "", groups: [], disabled: false, session_timeout_secs: 1800, reset_totp: false }
      : {
          username: user.username,
          display_name: user.display_name,
          password: "",
          groups: user.groups,
          disabled: user.disabled,
          session_timeout_secs: user.session_timeout_secs,
          reset_totp: false,
        },
    validate: {
      username: (v) => (v.trim() ? null : t("Enter a username")),
      password: (v) => (isNew ? (v.length >= 8 ? null : t("At least 8 characters")) : v && v.length < 8 ? t("At least 8 characters") : null),
    },
  });
  const save = useMutation({
    mutationFn: async (v: Values) => {
      const timeout = v.session_timeout_secs === "" ? null : Number(v.session_timeout_secs);
      if (isNew) {
        return unwrap(
          api.POST("/admin/users", {
            body: {
              username: v.username.trim(),
              display_name: v.display_name.trim() || null,
              password: v.password,
              groups: v.groups,
              disabled: v.disabled,
              session_timeout_secs: timeout,
            },
          }),
        );
      }
      return unwrap(
        api.PATCH("/admin/users/{username}", {
          params: { path: { username: user.username } },
          body: {
            username: v.username.trim() !== user.username ? v.username.trim() : null,
            display_name: v.display_name.trim() || null,
            password: v.password || null,
            groups: v.groups,
            disabled: v.disabled,
            session_timeout_secs: timeout,
            reset_totp: v.reset_totp,
          },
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
    <Modal opened onClose={onClose} title={isNew ? t("New user") : t("Edit {{name}}", { name: user.username })}>
      <form onSubmit={form.onSubmit((v) => save.mutate(v))}>
        <Stack>
          <TextInput
            label={t("Username")}
            required
            disabled={self}
            description={isNew || self ? undefined : t("Renaming keeps the user's sessions, tokens and zone access")}
            {...form.getInputProps("username")}
          />
          <TextInput label={t("Display name")} placeholder={form.values.username} {...form.getInputProps("display_name")} />
          {(isNew || user.source === "local") && <PasswordInput
            label={isNew ? t("Password") : t("New password")}
            description={isNew ? undefined : t("Leave empty to keep it; a new one logs the user out")}
            autoComplete="new-password"
            {...form.getInputProps("password")}
          />}
          <MultiSelect label={t("Roles")} description={t("Everyone is implied")} data={roles} searchable {...form.getInputProps("groups")} />
          <NumberInput
            label={t("Session timeout (seconds)")}
            description={t("Idle time before a login ends; 0 never")}
            min={0}
            max={604800}
            {...form.getInputProps("session_timeout_secs")}
          />
          <Switch
            label={t("Disabled")}
            description={t("Disabling logs the user out and deletes their API tokens")}
            disabled={self}
            {...form.getInputProps("disabled", { type: "checkbox" })}
          />
          {!isNew && user.totp_enabled && (
            <Switch
              label={t("Turn off two-factor authentication")}
              description={t("For a user who lost their authenticator")}
              {...form.getInputProps("reset_totp", { type: "checkbox" })}
            />
          )}
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              {t("Cancel")}
            </Button>
            <Button type="submit" loading={save.isPending}>
              {isNew ? t("Create") : t("Save")}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

export function UsersPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can, session } = useAuth();
  const users = useQuery({ queryKey: ["admin", "users"], queryFn: () => unwrap(api.GET("/admin/users")) });
  const roles = useQuery({ queryKey: ["admin", "roles"], queryFn: () => unwrap(api.GET("/admin/roles")) });
  const [editing, setEditing] = useState<User | "new" | null>(null);
  const [tokenFor, setTokenFor] = useState<string | null>(null);
  const remove = useMutation({
    mutationFn: (username: string) => unwrap(api.DELETE("/admin/users/{username}", { params: { path: { username } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["admin"] }),
    onError: showError,
  });
  const roleNames = (roles.data ?? []).map((r) => r.name).filter((n) => n !== "Everyone");
  return (
    <>
      <PageHeader
        title={t("Users")}
        description={t("Who may sign in, and their roles. At least one enabled user always stays in Administrators.")}
        actions={can("administration", "modify") && <Button onClick={() => setEditing("new")}>{t("New user")}</Button>}
      />
      <Table.ScrollContainer minWidth={760}>
        <Table striped highlightOnHover>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Username")}</Table.Th>
              <Table.Th>{t("Display name")}</Table.Th>
              <Table.Th>{t("Roles")}</Table.Th>
              <Table.Th>{t("Last login")}</Table.Th>
              <Table.Th>{t("Sessions")}</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {(users.data ?? []).map((u) => (
              <Table.Tr key={u.username}>
                <Table.Td>
                  <Group gap={6}>
                    <Text size="sm" fw={500}>
                      {u.username}
                    </Text>
                    {u.disabled && <Badge color="gray">{t("disabled")}</Badge>}
                    {u.source !== "local" && (
                      <Badge color="violet" variant="light">
                        {u.source === "oidc" ? t("SSO") : t("LDAP")}
                      </Badge>
                    )}
                    {u.totp_enabled && (
                      <Badge color="teal" variant="light">
                        {t("2FA")}
                      </Badge>
                    )}
                    {u.username === session?.username && <Badge variant="outline">{t("you")}</Badge>}
                  </Group>
                </Table.Td>
                <Table.Td>{u.display_name}</Table.Td>
                <Table.Td>
                  <Group gap={4}>
                    {u.groups.map((g) => (
                      <Badge key={g} variant="light">
                        {g}
                      </Badge>
                    ))}
                  </Group>
                </Table.Td>
                <Table.Td>{u.last_login ? `${when(u.last_login.at)} (${u.last_login.from})` : t("never")}</Table.Td>
                <Table.Td>{u.sessions}</Table.Td>
                <Table.Td>
                  <Group gap={4} justify="flex-end" wrap="nowrap">
                    {can("administration", "modify") && (
                      <Button size="xs" variant="subtle" onClick={() => setEditing(u)}>
                        {t("Edit")}
                      </Button>
                    )}
                    {can("administration", "modify") && !u.disabled && (
                      <Button size="xs" variant="subtle" onClick={() => setTokenFor(u.username)}>
                        {t("API token")}
                      </Button>
                    )}
                    {can("administration", "delete") && u.username !== session?.username && (
                      <Button size="xs" variant="subtle" color="red" onClick={() => confirmDelete(u.username, () => remove.mutate(u.username))}>
                        {t("Delete")}
                      </Button>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      {editing && <UserModal user={editing} roles={roleNames} onClose={() => setEditing(null)} />}
      {tokenFor && (
        <NewTokenModal
          title={t("New API token for {{name}}", { name: tokenFor })}
          onClose={() => setTokenFor(null)}
          create={async (body) => {
            const r = await unwrap(api.POST("/admin/users/{username}/tokens", { params: { path: { username: tokenFor } }, body }));
            void qc.invalidateQueries({ queryKey: ["admin"] });
            return r;
          }}
        />
      )}
    </>
  );
}
