import { Alert, Group, Loader, Modal, Stack, Table, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../api/client";
import { useAuth } from "../auth";
import { listLabel } from "./FilterListPicker";
import { removalSuggested, spanLabel } from "./lists";
import { PreviewButton } from "./PreviewButton";
import { when } from "./util";

type List = Schemas["ListInfo"];
type Health = Schemas["ListHealth"];

const n = (v: number) => v.toLocaleString();

/** One list's health: hits, overlap with other lists and the rules that decided the most queries. */
export function ListHealthModal({
  list,
  health,
  days,
  lists,
  healthOf,
  onClose,
}: {
  list: List;
  health: Health;
  days: number;
  lists: List[];
  healthOf: (id: number) => Health | undefined;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const span = spanLabel(days);
  const byId = new Map(lists.map((l) => [l.id, l]));
  const name = (id: number) => {
    const l = byId.get(id);
    return l ? listLabel(l) : `#${id}`;
  };
  const top = useQuery({
    queryKey: ["lists-top-rules", list.id, days],
    queryFn: () => unwrap(api.GET("/filtering/lists/{id}/top-rules", { params: { path: { id: list.id }, query: { days, node: "cluster" } } })),
  });
  const pct = (part: number, whole: number) => (whole > 0 ? `${Math.floor((part * 100) / whole)}%` : "—");
  const shared = health.rules - health.unique_rules;
  return (
    <Modal opened onClose={onClose} size="lg" title={t("Health of {{name}}", { name: listLabel(list) })}>
      <Stack data-testid="list-health">
        <Group gap="xl">
          <Stat label={t("Hits ({{span}})", { span })} value={n(health.hits)} />
          <Stat label={t("Only here")} value={n(health.sole_hits)} />
          <Stat label={t("Rules")} value={n(health.rules)} />
          <Stat label={t("Unique")} value={n(health.unique_rules)} />
          <Stat label={t("Shared")} value={n(shared)} />
        </Group>
        <Text size="xs" c="dimmed">
          {t("Hits are queries decided by a rule of this list, whichever other lists hold the rule too. “Only here” counts those no other list of the client held.")}
        </Text>
        <Group gap="xl">
          <Text size="sm">{t("In use since: {{when}}", { when: when(health.loaded_since) })}</Text>
          {health.stale_since && <Text size="sm">{t("Unchanged since: {{when}}", { when: when(health.stale_since) })}</Text>}
        </Group>
        {health.served_from && (
          <Text size="sm" data-testid="served-from">
            {t("Served from: {{host}} since {{when}}", { host: health.served_from, when: when(health.served_since) })}
            {health.url_error ? ` (${t("the list's own address failed: {{error}}", { error: health.url_error })})` : ""}
          </Text>
        )}
        {removalSuggested(health) && health.covered_by && (
          <Alert color="blue" variant="light" data-testid="removal-suggested">
            <Stack gap="xs">
              <Text size="sm">
                {t("Every query it matched in the last {{span}} was also matched by another list, and {{p}}% of its rules are in {{other}}: it can likely be removed.", {
                  span,
                  p: health.covered_by.percent,
                  other: name(health.covered_by.list_id),
                })}
              </Text>
              {can("filtering", "modify") && (
                <Group>
                  <PreviewButton label={t("Preview removal")} change={() => ({ op: "delete_list", id: list.id })} />
                </Group>
              )}
            </Stack>
          </Alert>
        )}
        <Text fw={500}>{t("Overlap with other lists")}</Text>
        {health.overlaps.length === 0 ? (
          <Text size="sm" c="dimmed">
            {t("No other list shares a rule with this one.")}
          </Text>
        ) : (
          <Table data-testid="list-overlap">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("List")}</Table.Th>
                <Table.Th ta="right">{t("Shared rules")}</Table.Th>
                <Table.Th ta="right">{t("Of this list")}</Table.Th>
                <Table.Th ta="right">{t("Of that list")}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {health.overlaps.map((o) => (
                <Table.Tr key={o.list_id}>
                  <Table.Td>
                    {name(o.list_id)}
                    {byId.get(o.list_id)?.mode === "trial" && (
                      <Text span size="xs" c="dimmed" ml={6}>
                        {t("trial: not enforced")}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td ta="right">{n(o.rules)}</Table.Td>
                  <Table.Td ta="right">{pct(o.rules, health.rules)}</Table.Td>
                  <Table.Td ta="right">{pct(o.rules, healthOf(o.list_id)?.rules ?? 0)}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
        <Text fw={500}>{t("Rules that decided the most queries ({{span}})", { span })}</Text>
        {top.isPending ? (
          <Loader size="sm" />
        ) : top.data && top.data.rules.length > 0 ? (
          <Table data-testid="list-top-rules">
            <Table.Tbody>
              {top.data.rules.map((r) => (
                <Table.Tr key={r.rule}>
                  <Table.Td>
                    <Text size="sm" ff="monospace" style={{ overflowWrap: "anywhere" }}>
                      {r.rule}
                    </Text>
                  </Table.Td>
                  <Table.Td ta="right">{n(r.count)}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        ) : (
          <Text size="sm" c="dimmed">
            {top.data && !top.data.query_log ? t("The query log is off.") : t("No rule of this list decided a logged query in {{span}}.", { span })}
          </Text>
        )}
      </Stack>
    </Modal>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <Text size="xs" c="dimmed">
        {label}
      </Text>
      <Text fw={600}>{value}</Text>
    </div>
  );
}
