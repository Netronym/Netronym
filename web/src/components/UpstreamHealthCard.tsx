import { Badge, Card, Group, Progress, Table, Text, Title, Tooltip } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../api/client";
import { breakerBadge, formatPercentiles, formatRate } from "./upstreamHealth";

/** Latency, errors, circuit breaker and share of traffic of each upstream; hidden without any. */
export function UpstreamHealthCard({ node }: { node: string }) {
  const { t } = useTranslation();
  const health = useQuery({
    queryKey: ["upstream-health", node],
    queryFn: () => unwrap(api.GET("/stats/upstreams", { params: { query: { node: node || undefined } } })),
    refetchInterval: 30_000,
  });
  const upstreams = health.data?.upstreams ?? [];
  if (upstreams.length === 0) return null;
  const minutes = Math.round((health.data?.window_seconds ?? 600) / 60);
  return (
    <Card withBorder padding="md">
      <Group justify="space-between" mb="xs">
        <Title order={5}>{t("Upstream health")}</Title>
        <Text size="xs" c="dimmed">
          {t("Last {{n}} minutes, strategy {{strategy}}", { n: minutes, strategy: health.data?.strategy ?? "" })}
        </Text>
      </Group>
      <Table.ScrollContainer minWidth={640}>
        <Table verticalSpacing={4} fz="sm">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Upstream")}</Table.Th>
              <Table.Th>{t("State")}</Table.Th>
              <Table.Th>{t("p50 / p95 / p99")}</Table.Th>
              <Table.Th>{t("Errors")}</Table.Th>
              <Table.Th>{t("Timeouts")}</Table.Th>
              <Table.Th>{t("Share")}</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {upstreams.map((u) => {
              const badge = breakerBadge(u.breaker);
              const down = u.breaker === "open" && u.open_for_seconds != null;
              const state = (
                <Badge color={badge.color} variant="light">
                  {t(badge.label)}
                </Badge>
              );
              return (
                <Table.Tr key={`${u.node ?? ""}|${u.address}`}>
                  <Table.Td>
                    <Group gap={4} wrap="nowrap">
                      <Text size="sm" truncate="end" maw={260} title={u.address}>
                        {u.address}
                      </Text>
                      {u.roles.map((r) => (
                        <Badge key={r} size="xs" variant="outline" color="gray">
                          {t(r)}
                        </Badge>
                      ))}
                      {u.node && (
                        <Badge size="xs" variant="light">
                          {u.node}
                        </Badge>
                      )}
                    </Group>
                  </Table.Td>
                  <Table.Td>
                    {down ? <Tooltip label={t("Next probe in {{n}} s", { n: Math.ceil(u.open_for_seconds ?? 0) })}>{state}</Tooltip> : state}
                  </Table.Td>
                  <Table.Td style={{ whiteSpace: "nowrap" }}>{formatPercentiles(u.p50_ms, u.p95_ms, u.p99_ms)}</Table.Td>
                  <Table.Td>{u.requests ? formatRate(u.error_rate) : "—"}</Table.Td>
                  <Table.Td>{u.requests ? formatRate(u.timeout_rate) : "—"}</Table.Td>
                  <Table.Td miw={90}>
                    <Progress value={u.share * 100} size="sm" color="grape" aria-label={t("Share of traffic")} />
                  </Table.Td>
                </Table.Tr>
              );
            })}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
    </Card>
  );
}
