import { Button, Stack, Text, Title } from "@mantine/core";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

export function NotFoundPage() {
  const { t } = useTranslation();
  return (
    <Stack align="center" mt="xl">
      <Title order={2}>{t("Page not found")}</Title>
      <Text c="dimmed">{t("There is nothing at this address.")}</Text>
      <Button component={Link} to="/">
        {t("Go to the dashboard")}
      </Button>
    </Stack>
  );
}
