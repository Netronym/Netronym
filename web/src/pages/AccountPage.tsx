import { Alert, Badge, Button, Card, Code, CopyButton, Group, Modal, NumberInput, PasswordInput, Stack, Table, Text, TextInput, Title } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, API_BASE, unwrap } from "../api/client";
import { useAuth } from "../auth";
import { PageHeader } from "../components/PageHeader";
import { NewTokenModal } from "../components/NewTokenModal";
import { confirmDelete, showError, showSaved, when } from "../components/util";

function PasswordCard() {
  const { t } = useTranslation();
  const form = useForm({
    initialValues: { current_password: "", new_password: "", confirm: "" },
    validate: {
      current_password: (v) => (v ? null : t("Enter your current password")),
      new_password: (v) => (v.length >= 8 ? null : t("At least 8 characters")),
      confirm: (v, values) => (v === values.new_password ? null : t("The passwords differ")),
    },
  });
  const change = useMutation({
    mutationFn: (body: { current_password: string; new_password: string }) => unwrap(api.PUT("/session/password", { body })),
    onSuccess: () => {
      form.reset();
      showSaved(t("Password changed; your other sessions were logged out"));
    },
    onError: showError,
  });
  return (
    <Card withBorder padding="lg">
      <Title order={4} mb="sm">
        {t("Change password")}
      </Title>
      <form onSubmit={form.onSubmit(({ confirm: _, ...v }) => change.mutate(v))}>
        <Stack maw={400}>
          <PasswordInput label={t("Current password")} autoComplete="current-password" {...form.getInputProps("current_password")} />
          <PasswordInput label={t("New password")} autoComplete="new-password" {...form.getInputProps("new_password")} />
          <PasswordInput label={t("Repeat the new password")} autoComplete="new-password" {...form.getInputProps("confirm")} />
          <Group>
            <Button type="submit" loading={change.isPending}>
              {t("Change password")}
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  );
}

function TwoFactorCard() {
  const { t } = useTranslation();
  const { session, refresh } = useAuth();
  const [opened, { open, close }] = useDisclosure();
  const [off, offHandlers] = useDisclosure();
  const [enrollment, setEnrollment] = useState<{ secret: string; qr_svg: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const begin = useMutation({
    mutationFn: () => unwrap(api.POST("/session/totp")),
    onSuccess: (r) => {
      setEnrollment(r);
      setCodes(null);
      setCode("");
      open();
    },
    onError: showError,
  });
  const confirm = useMutation({
    mutationFn: () => unwrap(api.POST("/session/totp/confirm", { body: { code: code.trim() } })),
    onSuccess: (r) => setCodes(r.recovery_codes),
    onError: showError,
  });
  const disable = useMutation({
    mutationFn: () => unwrap(api.DELETE("/session/totp", { body: { password } })),
    onSuccess: async () => {
      setPassword("");
      offHandlers.close();
      showSaved(t("Two-factor authentication is off"));
      await refresh();
    },
    onError: showError,
  });
  const finish = async () => {
    close();
    setEnrollment(null);
    setCodes(null);
    await refresh();
  };
  return (
    <Card withBorder padding="lg">
      <Group justify="space-between" mb="sm">
        <Title order={4}>{t("Two-factor authentication")}</Title>
        {session?.totp_enabled ? (
          <Badge color="teal">{t("On")}</Badge>
        ) : (
          <Badge color="gray">{t("Off")}</Badge>
        )}
      </Group>
      <Text size="sm" c="dimmed" mb="md">
        {t("Logins ask for a code from an authenticator app (such as Aegis, Google Authenticator or 1Password) after the password.")}
      </Text>
      {session?.totp_enabled ? (
        <Group>
          <Text size="sm">{t("{{n}} recovery codes left", { n: session.recovery_codes_left ?? 0 })}</Text>
          <Button variant="light" color="red" onClick={offHandlers.open}>
            {t("Turn off")}
          </Button>
        </Group>
      ) : (
        <Button onClick={() => begin.mutate()} loading={begin.isPending}>
          {t("Turn on")}
        </Button>
      )}
      <Modal opened={opened} onClose={codes ? finish : close} title={t("Turn on two-factor authentication")} size="md">
        {codes ? (
          <Stack>
            <Alert color="yellow">
              {t("Two-factor authentication is on. Keep these recovery codes somewhere safe: each works once in place of a code if you lose the device. They are not shown again.")}
            </Alert>
            <Code block data-testid="recovery-codes">
              {codes.join("\n")}
            </Code>
            <Group justify="flex-end">
              <CopyButton value={codes.join("\n")}>
                {({ copied, copy }) => (
                  <Button color={copied ? "teal" : "blue"} onClick={copy}>
                    {copied ? t("Copied") : t("Copy")}
                  </Button>
                )}
              </CopyButton>
              <Button variant="default" onClick={finish}>
                {t("Done")}
              </Button>
            </Group>
          </Stack>
        ) : (
          enrollment && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                confirm.mutate();
              }}
            >
              <Stack>
                <Text size="sm">{t("1. Scan this code with your authenticator app, or enter the key by hand.")}</Text>
                {/* The SVG is generated by the server from the secret, not user input. */}
                <div style={{ width: 200, height: 200, background: "white", alignSelf: "center" }} dangerouslySetInnerHTML={{ __html: enrollment.qr_svg }} />
                <Code block data-testid="totp-secret" style={{ wordBreak: "break-all" }}>
                  {enrollment.secret}
                </Code>
                <TextInput
                  label={t("2. Enter the code the app shows")}
                  autoComplete="one-time-code"
                  value={code}
                  onChange={(e) => setCode(e.currentTarget.value)}
                />
                <Group justify="flex-end">
                  <Button type="submit" loading={confirm.isPending} disabled={!code.trim()}>
                    {t("Turn on")}
                  </Button>
                </Group>
              </Stack>
            </form>
          )
        )}
      </Modal>
      <Modal opened={off} onClose={offHandlers.close} title={t("Turn off two-factor authentication")}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            disable.mutate();
          }}
        >
          <Stack>
            <PasswordInput label={t("Your password")} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.currentTarget.value)} />
            <Group justify="flex-end">
              <Button type="submit" color="red" loading={disable.isPending} disabled={!password}>
                {t("Turn off")}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Card>
  );
}

function ProfileCard() {
  const { t } = useTranslation();
  const { session, refresh } = useAuth();
  const form = useForm({
    initialValues: { display_name: session?.display_name ?? "", session_timeout_secs: (session?.session_timeout_secs ?? 1800) as number | string },
  });
  const save = useMutation({
    mutationFn: (v: typeof form.values) =>
      unwrap(api.PATCH("/session", { body: { display_name: v.display_name.trim(), session_timeout_secs: v.session_timeout_secs === "" ? null : Number(v.session_timeout_secs) } })),
    onSuccess: () => {
      void refresh();
      showSaved();
    },
    onError: showError,
  });
  return (
    <Card withBorder padding="lg">
      <Title order={4} mb="sm">
        {t("Profile")}
      </Title>
      <form onSubmit={form.onSubmit((v) => save.mutate(v))}>
        <Stack maw={400}>
          <TextInput label={t("Display name")} placeholder={session?.username} {...form.getInputProps("display_name")} />
          <NumberInput
            label={t("Session timeout (seconds)")}
            description={t("Idle time before a login ends; 0 never")}
            min={0}
            max={604800}
            {...form.getInputProps("session_timeout_secs")}
          />
          <Group>
            <Button type="submit" loading={save.isPending}>
              {t("Save")}
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  );
}

function TokensCard() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const tokens = useQuery({ queryKey: ["tokens"], queryFn: () => unwrap(api.GET("/session/tokens")) });
  const [opened, { open, close }] = useDisclosure();
  const remove = useMutation({
    mutationFn: (id: string) => unwrap(api.DELETE("/session/tokens/{id}", { params: { path: { id } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }),
    onError: showError,
  });
  return (
    <Card withBorder padding="lg">
      <Group justify="space-between" mb="sm">
        <div>
          <Title order={4}>{t("Sessions and API tokens")}</Title>
          <Text size="xs" c="dimmed">
            {t("AI assistants (MCP) connect to {{url}} with a token", { url: `${window.location.origin}${API_BASE}/mcp` })}
          </Text>
        </div>
        <Button size="xs" onClick={open}>
          {t("New API token")}
        </Button>
      </Group>
      <Table.ScrollContainer minWidth={640}>
        <Table striped>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Kind")}</Table.Th>
              <Table.Th>{t("Name / browser")}</Table.Th>
              <Table.Th>{t("Last used")}</Table.Th>
              <Table.Th>{t("From")}</Table.Th>
              <Table.Th>{t("Expires")}</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {(tokens.data ?? []).map((tk) => (
              <Table.Tr key={tk.id}>
                <Table.Td>
                  <Badge variant="light" color={tk.kind === "api" ? "grape" : "blue"}>
                    {tk.kind === "api" ? t("API token") : t("Login")}
                  </Badge>{" "}
                  {tk.current && <Badge variant="outline">{t("this session")}</Badge>}
                </Table.Td>
                <Table.Td>
                  <Text size="sm" lineClamp={1} maw={260}>
                    {tk.name ?? tk.user_agent ?? "—"}
                  </Text>
                </Table.Td>
                <Table.Td>{when(tk.last_seen)}</Table.Td>
                <Table.Td>{tk.last_address}</Table.Td>
                <Table.Td>{tk.expires ? when(tk.expires) : t("never")}</Table.Td>
                <Table.Td>
                  {!tk.current && (
                    <Button
                      size="xs"
                      variant="subtle"
                      color="red"
                      onClick={() => confirmDelete(tk.name ?? t("this session"), () => remove.mutate(tk.id))}
                    >
                      {tk.kind === "api" ? t("Delete") : t("End")}
                    </Button>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      {opened && (
        <NewTokenModal
          title={t("New API token")}
          onClose={close}
          create={async (body) => {
            const r = await unwrap(api.POST("/session/tokens", { body }));
            void qc.invalidateQueries({ queryKey: ["tokens"] });
            return r;
          }}
        />
      )}
    </Card>
  );
}

export function AccountPage() {
  const { t } = useTranslation();
  const { session } = useAuth();
  return (
    <>
      <PageHeader title={t("Account")} description={t("Signed in as {{name}} ({{user}})", { name: session?.display_name, user: session?.username })} />
      <Stack>
        <ProfileCard />
        {session?.source === "local" && <PasswordCard />}
        <TwoFactorCard />
        <TokensCard />
      </Stack>
    </>
  );
}
