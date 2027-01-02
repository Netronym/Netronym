import { Alert, Anchor, Button, Group, Loader, Modal, SegmentedControl, Stack, Table, Tabs, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, ApiError, unwrap, type Schemas } from "../api/client";
import { useAuth } from "../auth";
import { clientLabel } from "./clientlabel";
import { queryLogLink } from "./querylinks";
import { when } from "./util";

type Change = Schemas["PreviewChange"];
type PreviewClass = Schemas["PreviewClass"];

/** "Preview" next to a Save button: what `change()` would have done to recent queries. */
export function PreviewButton({ change, disabled, label }: { change: () => Change | null; disabled?: boolean; label?: string }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const [shown, setShown] = useState<Change | null>(null);
  if (!can("filtering", "modify") || !can("logs", "view")) return null;
  return (
    <>
      <Button variant="default" disabled={disabled} onClick={() => setShown(change())}>
        {label ?? t("Preview")}
      </Button>
      {shown && <PreviewModal change={shown} onClose={() => setShown(null)} />}
    </>
  );
}

function PreviewModal({ change, onClose }: { change: Change; onClose: () => void }) {
  const { t } = useTranslation();
  const [hours, setHours] = useState("24");
  const preview = useQuery({
    queryKey: ["preview", JSON.stringify(change), hours],
    queryFn: ({ signal }) => unwrap(api.POST("/filtering/preview", { body: { change, hours: Number(hours) }, signal })),
    // The previous run (another window, a cancelled one) may still be letting go of the slot.
    retry: (failures, e) => e instanceof ApiError && e.code === "preview_busy" && failures < 10,
    retryDelay: 300,
    gcTime: 0,
    refetchOnWindowFocus: false,
  });
  const r = preview.data;
  return (
    <Modal opened onClose={onClose} size="xl" zIndex={400} title={t("What this change would have done")}>
      <Stack>
        <SegmentedControl
          value={hours}
          onChange={setHours}
          data={[
            { value: "1", label: t("Last hour") },
            { value: "24", label: t("Last 24 hours") },
            { value: "168", label: t("Last 7 days") },
          ]}
        />
        {preview.isPending && (
          <Group>
            <Loader size="sm" />
            <Text size="sm">{t("Replaying the query log…")}</Text>
            <Button variant="subtle" size="compact-sm" onClick={onClose}>
              {t("Cancel")}
            </Button>
          </Group>
        )}
        {preview.error && (
          <Alert color="red">
            {preview.error instanceof ApiError && preview.error.code === "preview_busy"
              ? t("Another preview is running. Try again in a moment.")
              : preview.error.message}
          </Alert>
        )}
        {r?.no_change && <Alert>{t("This change doesn't change any filtering setting.")}</Alert>}
        {r && !r.no_change && <Report r={r} />}
      </Stack>
    </Modal>
  );
}

function Report({ r }: { r: Schemas["PreviewReport"] }) {
  const { t } = useTranslation();
  const nothing = r.newly_blocked.queries + r.newly_allowed.queries + r.changed_answer.queries === 0;
  return (
    <Stack>
      <Text size="sm">
        {t("{{queries}} logged queries from {{since}} to {{until}}; {{unchanged}} would be decided the same way.", {
          queries: r.queries.toLocaleString(),
          since: when(r.since),
          until: when(r.until),
          unchanged: r.unchanged.toLocaleString(),
        })}
      </Text>
      {r.partial === "rows" && (
        <Alert color="yellow">{t("Only the newest {{n}} queries were replayed.", { n: r.queries.toLocaleString() })}</Alert>
      )}
      {r.partial === "time" && (
        <Alert color="yellow">{t("The time limit was reached: only the newest {{n}} queries were replayed.", { n: r.queries.toLocaleString() })}</Alert>
      )}
      {r.notes.includes("anonymized_clients") && (
        <Text size="xs" c="dimmed">
          {t("Client addresses are anonymized in the query log: clients are told apart by network.")}
        </Text>
      )}
      {nothing && <Text>{t("Nothing would have changed.")}</Text>}
      <ClassSection title={t("Newly blocked")} color="red" c={r.newly_blocked} />
      <ClassSection title={t("Newly allowed")} color="green" c={r.newly_allowed} />
      <ClassSection title={t("Changed answer")} color="blue" c={r.changed_answer} />
    </Stack>
  );
}

function ClassSection({ title, color, c }: { title: string; color: string; c: PreviewClass }) {
  const { t } = useTranslation();
  if (c.queries === 0) return null;
  const plus = (capped: boolean) => (capped ? "+" : "");
  return (
    <Stack gap="xs">
      <Group gap="sm">
        <Text fw={600} c={color}>
          {title}
        </Text>
        <Text size="sm" c="dimmed">
          {t("{{queries}} queries · {{names}} names · {{clients}} clients", {
            queries: c.queries.toLocaleString(),
            names: `${c.names.toLocaleString()}${plus(c.names_capped)}`,
            clients: `${c.clients.toLocaleString()}${plus(c.clients_capped)}`,
          })}
        </Text>
      </Group>
      <Tabs defaultValue="names">
        <Tabs.List>
          <Tabs.Tab value="names">{t("Names")}</Tabs.Tab>
          <Tabs.Tab value="clients">{t("Clients")}</Tabs.Tab>
          <Tabs.Tab value="examples">{t("Examples")}</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="names" pt="xs">
          <Table.ScrollContainer minWidth={560}>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t("Name")}</Table.Th>
                  <Table.Th>{t("Queries")}</Table.Th>
                  <Table.Th>{t("Clients")}</Table.Th>
                  <Table.Th>{t("Before → After")}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {c.top_names.map((n) => (
                  <Table.Tr key={n.name}>
                    <Table.Td>
                      <Anchor component={Link} to={queryLogLink({ name: n.name })} size="sm">
                        {n.name}
                      </Anchor>
                    </Table.Td>
                    <Table.Td>{n.queries.toLocaleString()}</Table.Td>
                    <Table.Td>{n.clients}</Table.Td>
                    <Table.Td>
                      <Text size="xs">
                        {n.before} → {n.after}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Tabs.Panel>
        <Tabs.Panel value="clients" pt="xs">
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Client")}</Table.Th>
                <Table.Th>{t("Name")}</Table.Th>
                <Table.Th>{t("Queries")}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {c.top_clients.map((x) => (
                <Table.Tr key={x.client}>
                  <Table.Td>
                    <Anchor component={Link} to={queryLogLink({ client: x.client })} size="sm">
                      {x.client}
                    </Anchor>
                  </Table.Td>
                  <Table.Td>{x.client_name ?? ""}</Table.Td>
                  <Table.Td>{x.queries.toLocaleString()}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Tabs.Panel>
        <Tabs.Panel value="examples" pt="xs">
          <Table.ScrollContainer minWidth={640}>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t("Time")}</Table.Th>
                  <Table.Th>{t("Client")}</Table.Th>
                  <Table.Th>{t("Name")}</Table.Th>
                  <Table.Th>{t("Type")}</Table.Th>
                  <Table.Th>{t("Before → After")}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {c.samples.map((s) => (
                  <Table.Tr key={s.id}>
                    <Table.Td>{when(s.time)}</Table.Td>
                    <Table.Td>{clientLabel(s)}</Table.Td>
                    <Table.Td>
                      <Anchor component={Link} to={queryLogLink({ name: s.qname, client: s.client })} size="sm">
                        {s.qname}
                      </Anchor>
                    </Table.Td>
                    <Table.Td>{s.qtype}</Table.Td>
                    <Table.Td>
                      <Text size="xs">
                        {s.before} → {s.after}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Tabs.Panel>
      </Tabs>
    </Stack>
  );
}
