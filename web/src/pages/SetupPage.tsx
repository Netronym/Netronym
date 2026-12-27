import { Alert, Button, Center, Paper, PasswordInput, Stack, Text, TextInput, Title } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router";
import { api } from "../api/client";
import { useAuth } from "../auth";
import { Logo } from "../components/Logo";

export function SetupPage() {
  const { t } = useTranslation();
  const { status, refresh } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const needCode = status?.setup_code_required ?? true;
  const form = useForm({
    initialValues: { setup_code: "", username: "admin", display_name: "", password: "", confirm: "" },
    validate: {
      setup_code: (v) => (!needCode || v.trim() ? null : t("Enter the setup code from the server log")),
      username: (v) => (/^[\p{L}\p{N}._@-]{1,255}$/u.test(v.trim()) ? null : t("Letters, digits, '.', '_', '-' or '@'")),
      password: (v) => (v.length >= 8 ? null : t("At least 8 characters")),
      confirm: (v, values) => (v === values.password ? null : t("The passwords differ")),
    },
  });

  const submit = form.onSubmit(async ({ confirm: _, ...values }) => {
    setBusy(true);
    setError(null);
    const { error: e } = await api.POST("/setup", {
      body: {
        username: values.username.trim(),
        password: values.password,
        display_name: values.display_name.trim() || null,
        setup_code: needCode ? values.setup_code.trim() : null,
      },
    });
    setBusy(false);
    if (e) {
      setError((e as { error?: { message?: string } }).error?.message ?? t("Setup failed"));
      return;
    }
    await refresh();
    navigate("/", { replace: true });
  });

  return (
    <Center mih="100vh" p="md">
      <Paper withBorder shadow="sm" p="xl" w={440}>
        <form onSubmit={submit}>
          <Stack>
            <Center>
              <Logo />
            </Center>
            <Title order={3} ta="center">
              {t("Welcome")}
            </Title>
            <Text size="sm" c="dimmed" ta="center">
              {t("Create the administrator account to finish setting up this server.")}
            </Text>
            {error && (
              <Alert color="red" role="alert">
                {error}
              </Alert>
            )}
            {needCode && (
              <TextInput
                label={t("Setup code")}
                description={t("Printed in the server log when netronymd started (journalctl -u netronym).")}
                autoComplete="one-time-code"
                {...form.getInputProps("setup_code")}
              />
            )}
            <TextInput label={t("Username")} autoComplete="username" {...form.getInputProps("username")} />
            <TextInput label={t("Display name")} placeholder={t("Optional")} {...form.getInputProps("display_name")} />
            <PasswordInput label={t("Password")} autoComplete="new-password" {...form.getInputProps("password")} />
            <PasswordInput label={t("Repeat the password")} autoComplete="new-password" {...form.getInputProps("confirm")} />
            <Button type="submit" loading={busy} fullWidth>
              {t("Create the administrator")}
            </Button>
          </Stack>
        </form>
      </Paper>
    </Center>
  );
}
