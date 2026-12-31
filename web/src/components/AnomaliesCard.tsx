import { Badge, Card, Group, Stack, Text, Title } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap } from "../api/client";
import { ago, KIND_TITLE } from "./anomalies";

/** The newest open findings of unusual activity on this node; hidden when there are none. */
export function AnomaliesCard() {
  const { t } = useTranslation();
  const list = useQuery({
    queryKey: ["anomalies", "card"],
    queryFn: () => unwrap(api.GET("/anomalies", { params: { query: { state: "open", limit: 3 } } })),
    refetchInterval: 60_000,
  });
  if (!list.data || list.data.open === 0) return null;
  return (
    <Card withBorder padding="md" mt="md" data-testid="anomalies-card">
      <Group justify="space-between" align="flex-start" mb="xs">
        <div>
          <Title order={5}>{t("Unusual activity")}</Title>
          <Text size="xs" c="dimmed">
            {t("Devices that did something they do not usually do.")}
          </Text>
        </div>
        <Badge color="orange">{t("{{n}} open", { n: list.data.open })}</Badge>
      </Group>
      <Stack gap={4}>
        {list.data.findings.map((f) => (
          <Group key={f.id} justify="space-between" wrap="nowrap" gap="xs">
            <Text size="sm" style={{ overflowWrap: "anywhere" }}>
              <b>{f.device_name ?? f.device}</b>: {t(KIND_TITLE[f.kind])}
              {f.domain ? ` (${f.domain})` : ""}
            </Text>
            <Text size="xs" c="dimmed" style={{ whiteSpace: "nowrap" }}>
              {ago(f.last_seen)}
            </Text>
          </Group>
        ))}
      </Stack>
      <Text size="sm" mt="xs" component={Link} to="/anomalies">
        {t("See all")}
      </Text>
    </Card>
  );
}
