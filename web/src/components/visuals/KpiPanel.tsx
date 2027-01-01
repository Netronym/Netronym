import { Badge, Card, Group, SimpleGrid, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { CardFrame, num } from "./common";

function Big({ label, value, sub, color, compact }: { label: string; value: string; sub?: string; color?: string; compact?: boolean }) {
  return (
    <Card withBorder padding="md">
      <Text size={compact ? "lg" : "xs"} c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      <Text fw={700} c={color} fz={compact ? 64 : 32} lh={1.1}>
        {value}
      </Text>
      {sub && (
        <Text size={compact ? "lg" : "xs"} c="dimmed">
          {sub}
        </Text>
      )}
    </Card>
  );
}

/** The last hour in big numbers, and whether protection is on. */
export function KpiPanel({ node, compact }: { node?: string; compact?: boolean }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const stats = useQuery({
    queryKey: ["stats", "hour", node ?? ""],
    queryFn: () => unwrap(api.GET("/stats", { params: { query: { span: "hour", node: node || undefined } } })),
    refetchInterval: 15_000,
  });
  const filtering = useQuery({ queryKey: ["filtering"], queryFn: () => unwrap(api.GET("/filtering")), enabled: can("filtering"), refetchInterval: 15_000 });
  const s = stats.data;
  const total = s?.totals.total ?? 0;
  const blocked = s?.totals.blocked ?? 0;
  const f = filtering.data;
  return (
    <CardFrame title={t("Last hour")} compact={compact} loading={stats.isFetching && !s} error={stats.error} unreachable={s?.unreachable_nodes}>
      <SimpleGrid cols={{ base: 2, md: 4 }} data-testid="kpi">
        <Big compact={compact} label={t("Queries")} value={num(total)} />
        <Big compact={compact} label={t("Blocked")} value={total ? `${((100 * blocked) / total).toFixed(1)}%` : "—"} sub={num(blocked)} color="red" />
        <Big compact={compact} label={t("Average time")} value={s ? `${s.average_ms.toFixed(1)} ms` : "—"} />
        <Big compact={compact} label={t("Clients")} value={num(s?.clients ?? 0)} />
      </SimpleGrid>
      {f && (
        <Group mt="md" gap="xs">
          <Text size={compact ? "lg" : "sm"}>{t("Protection")}</Text>
          <Badge size={compact ? "xl" : "md"} color={f.active ? "green" : "orange"} variant="light">
            {f.active ? t("Active") : f.protection ? t("Paused") : t("Off")}
          </Badge>
        </Group>
      )}
    </CardFrame>
  );
}
