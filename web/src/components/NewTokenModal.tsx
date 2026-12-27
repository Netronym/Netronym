// Creating an API token: a name and an expiry, then the token shown once.
import { Alert, Button, Code, CopyButton, Group, Modal, NumberInput, Stack, Text, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { showError } from "./util";

export function NewTokenModal({
  title,
  onClose,
  create,
}: {
  title: string;
  onClose: () => void;
  create: (body: { name: string; expires_in_days: number | null }) => Promise<{ token: string }>;
}) {
  const { t } = useTranslation();
  const [created, setCreated] = useState<string | null>(null);
  const form = useForm<{ name: string; expires_in_days: number | string }>({
    initialValues: { name: "", expires_in_days: "" },
    validate: { name: (v) => (v.trim() ? null : t("Give the token a name")) },
  });
  const mutation = useMutation({
    mutationFn: (v: typeof form.values) => create({ name: v.name.trim(), expires_in_days: v.expires_in_days === "" ? null : Number(v.expires_in_days) }),
    onSuccess: (r) => setCreated(r.token),
    onError: showError,
  });
  return (
    <Modal opened onClose={onClose} title={title}>
      {created ? (
        <Stack>
          <Alert color="yellow">{t("Copy the token now: it is not shown again.")}</Alert>
          <Code block style={{ wordBreak: "break-all" }}>
            {created}
          </Code>
          <Text size="sm" c="dimmed">
            {t("Send it as: Authorization: Bearer <token>")}
          </Text>
          <Group justify="flex-end">
            <CopyButton value={created}>
              {({ copied, copy }) => (
                <Button color={copied ? "teal" : "blue"} onClick={copy}>
                  {copied ? t("Copied") : t("Copy")}
                </Button>
              )}
            </CopyButton>
            <Button variant="default" onClick={onClose}>
              {t("Done")}
            </Button>
          </Group>
        </Stack>
      ) : (
        <form onSubmit={form.onSubmit((v) => mutation.mutate(v))}>
          <Stack>
            <TextInput label={t("Name")} description={t("What the token is for")} {...form.getInputProps("name")} />
            <NumberInput label={t("Expires after (days)")} placeholder={t("Never")} min={1} {...form.getInputProps("expires_in_days")} />
            <Group justify="flex-end">
              <Button type="submit" loading={mutation.isPending}>
                {t("Create")}
              </Button>
            </Group>
          </Stack>
        </form>
      )}
    </Modal>
  );
}
