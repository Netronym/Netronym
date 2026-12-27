import { Alert, Button, Center, Divider, Paper, PasswordInput, Stack, TextInput, Title } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useState } from "react";
import { useLocation, useSearchParams } from "react-router";
import { useTranslation } from "react-i18next";
import { api, API_BASE } from "../api/client";
import { useAuth } from "../auth";
import { Logo } from "../components/Logo";

export function LoginPage() {
  const { t } = useTranslation();
  const { refresh, status } = useAuth();
  const [params] = useSearchParams();
  const location = useLocation();
  const [error, setError] = useState<string | null>(params.get("sso_error"));
  const [busy, setBusy] = useState(false);
  // The account has two-factor authentication: a code is asked for after the password.
  const [needCode, setNeedCode] = useState(false);
  const form = useForm({
    initialValues: { username: "", password: "", totp: "" },
    validate: {
      username: (v) => (v.trim() ? null : t("Enter your username")),
      password: (v) => (v ? null : t("Enter your password")),
      totp: (v) => (!needCode || v.trim() ? null : t("Enter the code")),
    },
  });

  const submit = form.onSubmit(async ({ totp, ...values }) => {
    setBusy(true);
    setError(null);
    const { error: e } = await api.POST("/session", {
      body: { ...values, totp: needCode ? totp.trim() : null, cookie: true },
    });
    setBusy(false);
    if (e) {
      const err = (e as { error?: { code?: string; message?: string } }).error;
      if (err?.code === "totp_required") {
        setNeedCode(true);
        return;
      }
      if (err?.code === "totp_invalid") form.setFieldValue("totp", "");
      setError(err?.message ?? t("Login failed"));
      return;
    }
    // The app sends a signed-in user on to where they were going.
    await refresh();
  });

  return (
    <Center mih="100vh" p="md">
      <Paper withBorder shadow="sm" p="xl" w={380}>
        <form onSubmit={submit}>
          <Stack>
            <Center>
              <Logo />
            </Center>
            <Title order={3} ta="center">
              {t("Sign in")}
            </Title>
            {error && (
              <Alert color="red" role="alert">
                {error}
              </Alert>
            )}
            <TextInput label={t("Username")} autoComplete="username" autoFocus={!needCode} readOnly={needCode} {...form.getInputProps("username")} />
            <PasswordInput label={t("Password")} autoComplete="current-password" readOnly={needCode} {...form.getInputProps("password")} />
            {needCode && (
              <TextInput
                label={t("Authentication code")}
                description={t("The six-digit code from your authenticator app, or a recovery code")}
                autoComplete="one-time-code"
                inputMode="text"
                autoFocus
                {...form.getInputProps("totp")}
              />
            )}
            <Button type="submit" loading={busy} fullWidth>
              {t("Sign in")}
            </Button>
            {status?.sso && (
              <>
                <Divider label={t("or")} />
                <Button
                  variant="default"
                  fullWidth
                  onClick={() => {
                    const from = (location.state as { from?: string } | null)?.from;
                    const back = from && from !== "/login" ? from : "/";
                    window.location.assign(`${API_BASE}/session/oidc/login?return_to=${encodeURIComponent(back)}`);
                  }}
                >
                  {t("Sign in with single sign-on")}
                </Button>
              </>
            )}
          </Stack>
        </form>
      </Paper>
    </Center>
  );
}
