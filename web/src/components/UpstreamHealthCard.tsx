import { Accordion, Badge, Card, Group, Progress, Table, Text, Title, Tooltip } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../api/client";
import { breakerBadge, checkSummary, formatDnssec, formatPercentiles, formatRate, resultLabel } from "./upstreamHealth";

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
  const checks = health.data?.checks;
  const recent = checks?.recent ?? [];
  return (
    <Card withBorder padding="md">
      <Group justify="space-between" mb="xs">
        <Title order={5}>{t("Upstream health")}</Title>
        <Text size="xs" c="dimmed">
          {t("Last {{n}} minutes, strategy {{strategy}}", { n: minutes, strategy: health.data?.strategy ?? "" })}
        </Text>
      </Group>
      <Table.ScrollContainer minWidth={820}>
        <Table verticalSpacing={4} fz="sm">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Upstream")}</Table.Th>
              <Table.Th>{t("State")}</Table.Th>
              <Table.Th>{t("p50 / p95 / p99")}</Table.Th>
              <Table.Th>{t("Errors")}</Table.Th>
              <Table.Th>{t("Timeouts")}</Table.Th>
              <Table.Th>{t("DNSSEC")}</Table.Th>
              {checks?.enabled && <Table.Th>{t("Checks")}</Table.Th>}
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
              const summary = checkSummary(u.checks);
              const dnssec = `${t("Secure")}: ${u.dnssec.secure} · ${t("Insecure")}: ${u.dnssec.insecure} · ${t("Bogus")}: ${u.dnssec.bogus} · ${t("Indeterminate")}: ${u.dnssec.indeterminate}`;
              const edeLabel = (e: { code: number; name: string; count: number }) => `EDE ${e.code} ${e.name} ×${e.count}`;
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
                    {u.ede.length > 0 && (
                      <Tooltip label={u.ede.map(edeLabel).join(", ")} multiline maw={360}>
                        <Group gap={4} mt={2}>
                          {u.ede.slice(0, 3).map((e) => (
                            <Badge key={e.code} size="xs" color="orange" variant="light">
                              {edeLabel(e)}
                            </Badge>
                          ))}
                        </Group>
                      </Tooltip>
                    )}
                  </Table.Td>
                  <Table.Td>
                    {down ? <Tooltip label={t("Next probe in {{n}} s", { n: Math.ceil(u.open_for_seconds ?? 0) })}>{state}</Tooltip> : state}
                  </Table.Td>
                  <Table.Td style={{ whiteSpace: "nowrap" }}>{formatPercentiles(u.p50_ms, u.p95_ms, u.p99_ms)}</Table.Td>
                  <Table.Td>{u.requests ? formatRate(u.error_rate) : "—"}</Table.Td>
                  <Table.Td>{u.requests ? formatRate(u.timeout_rate) : "—"}</Table.Td>
                  <Table.Td style={{ whiteSpace: "nowrap" }}>
                    <Tooltip label={dnssec}>
                      <span>{formatDnssec(u.dnssec)}</span>
                    </Tooltip>
                  </Table.Td>
                  {checks?.enabled && (
                    <Table.Td>
                      {summary ? (
                        <Tooltip
                          label={`${t("Same")}: ${u.checks.same} · ${t("Different addresses")}: ${u.checks.different_addresses} · ${t("Different response code")}: ${u.checks.different_rcode} · ${t("Filtered by this upstream")}: ${u.checks.filtered} · ${t("Filtered by the other upstream")}: ${u.checks.reference_filtered} · ${t("Unanswered")}: ${u.checks.unanswered}`}
                          multiline
                          maw={360}
                        >
                          <Badge color={summary.color} variant="light">
                            {summary.text}
                          </Badge>
                        </Tooltip>
                      ) : (
                        "—"
                      )}
                    </Table.Td>
                  )}
                  <Table.Td miw={90}>
                    <Progress value={u.share * 100} size="sm" color="grape" aria-label={t("Share of traffic")} />
                  </Table.Td>
                </Table.Tr>
              );
            })}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      {checks?.enabled && !checks.examples && (
        <Text size="xs" c="dimmed" mt="xs">
          {t("Names are not kept while the query log is off")}
        </Text>
      )}
      {recent.length > 0 && (
        <Accordion variant="contained" mt="md">
          <Accordion.Item value="recent">
            <Accordion.Control>{t("Recent disagreements ({{n}})", { n: recent.length })}</Accordion.Control>
            <Accordion.Panel>
              <Table.ScrollContainer minWidth={720}>
                <Table verticalSpacing={4} fz="xs">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>{t("Time")}</Table.Th>
                      <Table.Th>{t("Name")}</Table.Th>
                      <Table.Th>{t("Type")}</Table.Th>
                      <Table.Th>{t("Result")}</Table.Th>
                      <Table.Th>{t("Upstream → answer")}</Table.Th>
                      <Table.Th>{t("Other → answer")}</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {recent.map((d, i) => (
                      <Table.Tr key={`${d.at}|${d.node ?? ""}|${i}`}>
                        <Table.Td style={{ whiteSpace: "nowrap" }}>{new Date(d.at).toLocaleString()}</Table.Td>
                        <Table.Td>{d.name}</Table.Td>
                        <Table.Td>{d.type}</Table.Td>
                        <Table.Td>{t(resultLabel(d.result))}</Table.Td>
                        <Table.Td>{`${d.upstream} → ${d.answer}`}</Table.Td>
                        <Table.Td>{`${d.reference} → ${d.reference_answer || "—"}`}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Table.ScrollContainer>
            </Accordion.Panel>
          </Accordion.Item>
        </Accordion>
      )}
    </Card>
  );
}
