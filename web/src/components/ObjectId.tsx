import { Button, CopyButton, Group, Text } from "@mantine/core";
import { useTranslation } from "react-i18next";

/** The stable id of a saved client or group, read-only, with a copy button. */
export function ObjectId({ id }: { id?: string | null }) {
  const { t } = useTranslation();
  if (!id) return null;
  return (
    <Group gap="xs" wrap="nowrap">
      <Text size="xs" c="dimmed">
        {t("ID")}
      </Text>
      <Text size="xs" c="dimmed" ff="monospace" data-testid="object-id">
        {id}
      </Text>
      <CopyButton value={id}>
        {({ copied, copy }) => (
          <Button size="compact-xs" variant="subtle" onClick={copy}>
            {copied ? t("Copied") : t("Copy")}
          </Button>
        )}
      </CopyButton>
    </Group>
  );
}
