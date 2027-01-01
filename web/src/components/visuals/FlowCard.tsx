import { SankeyChart } from "@mantine/charts";
import { Alert, Anchor, Group, SegmentedControl, Table, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { queryLogLink } from "../querylinks";
import { CardFrame, Empty, num, useNoMotion } from "./common";
import { flowGraph } from "./shape";

type Span = "hour" | "day" | "week";

/** Where queries went: client group, how they were answered, the upstream and the response code. */
export function FlowCard({ node, compact, height }: { node?: string; compact?: boolean; height?: number }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const noMotion = useNoMotion();
  const [span, setSpan] = useState<Span>("day");
  const [table, setTable] = useState(false);
  const q = useQuery({
    queryKey: ["visual-flow", node ?? "", span],
    queryFn: () => unwrap(api.GET("/stats/flow", { params: { query: { span, node: node || undefined } } })),
    refetchInterval: 15_000,
  });
  const r = q.data;
  const graph = useMemo(() => (r ? flowGraph(r, { noGroup: t("No group"), otherUpstreams: t("Other upstreams") }) : null), [r, t]);
  const kinds = graph?.nodes.filter((n) => n.stage === "kind") ?? [];
  const total = r?.total ?? 0;

  let body;
  if (!r || !graph) body = null;
  else if (!r.enabled) body = <Alert color="yellow">{t("Statistics are off")}</Alert>;
  else if (r.total === 0) body = <Empty>{t("No queries in this period")}</Empty>;
  else if (table) {
    body = (
      <Table striped aria-label={t("Query flow")}>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{t("From")}</Table.Th>
            <Table.Th>{t("To")}</Table.Th>
            <Table.Th ta="right">{t("Queries")}</Table.Th>
            <Table.Th ta="right">{t("Share")}</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {graph.links
            .slice()
            .sort((a, b) => b.value - a.value)
            .map((l) => (
              <Table.Tr key={`${l.source}-${l.target}`}>
                <Table.Td>{graph.nodes[l.source].name}</Table.Td>
                <Table.Td>{graph.nodes[l.target].name}</Table.Td>
                <Table.Td ta="right">{num(l.value)}</Table.Td>
                <Table.Td ta="right">{((100 * l.value) / total).toFixed(1)}%</Table.Td>
              </Table.Tr>
            ))}
        </Table.Tbody>
      </Table>
    );
  } else {
    body = (
      <>
        <SankeyChart
          data={{ nodes: graph.nodes.map((n) => ({ name: n.name, color: n.color })), links: graph.links.map((l) => ({ ...l })) }}
          height={height ?? (compact ? 520 : 420)}
          nodePadding={16}
          nodeWidth={12}
          valueFormatter={num}
          tooltipProps={{ isAnimationActive: !noMotion }}
          aria-label={t("Query flow")}
        />
        {r.other > 0 && <Text size="xs" c="dimmed">{t("{{n}} more queries in rarer combinations", { n: num(r.other) })}</Text>}
      </>
    );
  }

  return (
    <CardFrame
      title={t("Query flow")}
      compact={compact}
      loading={q.isFetching && !r}
      error={q.error}
      unreachable={r?.unreachable_nodes}
      table={r?.enabled && r.total > 0 ? { value: table, onChange: setTable } : null}
      controls={
        <SegmentedControl size="xs" value={span} onChange={(v) => setSpan(v as Span)} data={[{ value: "hour", label: t("Hour") }, { value: "day", label: t("Day") }, { value: "week", label: t("Week") }]} />
      }
    >
      {body}
      {!compact && can("logs") && kinds.length > 0 && (
        <Group gap="md" mt="xs">
          <Text size="xs" c="dimmed">{t("In the query log:")}</Text>
          {kinds.map((k) => (
            <Anchor key={k.key} component={Link} to={queryLogLink({ kind: k.key.slice(2) })} size="xs">
              {k.name}
            </Anchor>
          ))}
        </Group>
      )}
    </CardFrame>
  );
}
