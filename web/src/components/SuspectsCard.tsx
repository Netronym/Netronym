import { Anchor, Button, Card, Group, Menu, Popover, Stack, Table, Text, Title } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { useAuth } from "../auth";
import { listLabel } from "./FilterListPicker";
import { useQuickRule } from "./QuickRuleMenu";
import { deviceLink, suspectQueriesLink } from "./querylinks";
import { showError, when } from "./util";

type Suspect = Schemas["OverblockSuspect"];

/** The count of devices a name was blocked for; it opens the list of them, each with links to its page and to its blocked queries of the name. */
function DevicesPopover({ suspect: s }: { suspect: Suspect }) {
  const { t } = useTranslation();
  return (
    <Popover position="bottom-start" width={340} withArrow shadow="md" withinPortal>
      <Popover.Target>
        <Button size="compact-sm" variant="subtle" data-testid="suspect-devices" aria-label={t("Show the devices of {{name}}", { name: s.name })}>
          {s.devices}
          {s.devices_capped ? "+" : ""}
        </Button>
      </Popover.Target>
      <Popover.Dropdown data-testid="suspect-device-list">
        <Stack gap="xs">
          {s.device_list.map((d) => (
            <Group key={d.address} justify="space-between" wrap="nowrap" align="flex-start" data-testid="suspect-device">
              <div style={{ minWidth: 0 }}>
                {d.name ? (
                  <>
                    <Text size="sm" style={{ overflowWrap: "anywhere" }}>
                      {d.name}
                    </Text>
                    <Text size="xs" c="dimmed">
                      {d.address}
                    </Text>
                  </>
                ) : (
                  <Text size="sm">{d.address}</Text>
                )}
              </div>
              <Group gap="xs" wrap="nowrap">
                <Anchor component={Link} to={deviceLink(d.address)} size="sm">
                  {t("Device")}
                </Anchor>
                <Anchor component={Link} to={suspectQueriesLink(s.name, d.address)} size="sm">
                  {t("Queries")}
                </Anchor>
              </Group>
            </Group>
          ))}
          {s.devices_capped && (
            <Text size="xs" c="dimmed">
              {t("Only the first {{n}} devices are kept; more were blocked for this name.", { n: s.devices })}
            </Text>
          )}
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}

/** Names this node blocked by filter lists that look over-blocked (retried, or allowed soon after). */
export function SuspectsCard({ hideWhenEmpty = false }: { hideWhenEmpty?: boolean }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const suspects = useQuery({ queryKey: ["suspects"], queryFn: () => unwrap(api.GET("/filtering/suspects")), refetchInterval: 30_000 });
  const lists = useQuery({ queryKey: ["lists"], queryFn: () => unwrap(api.GET("/filtering/lists")) });
  const quick = useQuickRule();
  const clear = useMutation({
    mutationFn: () => unwrap(api.DELETE("/filtering/suspects")),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["suspects"] }),
    onError: showError,
  });
  if (suspects.isPending) return null;
  const rows = suspects.data ?? [];
  if (rows.length === 0 && hideWhenEmpty) return null;
  const modify = can("filtering", "modify");
  const label = (id: number) => {
    const l = lists.data?.find((x) => x.id === id);
    return l ? listLabel(l) : `#${id}`;
  };
  const allow = (domain: string, target: { group?: string; client?: string } = {}) => quick.mutate({ domain, block: false, ...target });
  return (
    <Card withBorder padding="md" mt="md" data-testid="suspects">
      <Group justify="space-between" align="flex-start" mb="xs">
        <div>
          <Title order={5}>{t("Possible over-blocking")}</Title>
          <Text size="xs" c="dimmed">
            {t("Names a device retried 10 or more times within a minute, or got answered soon after a block (someone paused or allowed it). This node, since it started.")}
          </Text>
        </div>
        {modify && rows.length > 0 && (
          <Button size="compact-sm" variant="default" loading={clear.isPending} onClick={() => clear.mutate()}>
            {t("Clear")}
          </Button>
        )}
      </Group>
      {rows.length === 0 ? (
        <Text size="sm" c="dimmed">
          {t("No signs of over-blocking.")}
        </Text>
      ) : (
        <Table.ScrollContainer minWidth={760}>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Name")}</Table.Th>
                <Table.Th>{t("Why")}</Table.Th>
                <Table.Th>{t("Lists")}</Table.Th>
                <Table.Th>{t("Devices")}</Table.Th>
                <Table.Th>{t("Last seen")}</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((s) => (
                <Table.Tr key={s.name}>
                  <Table.Td>
                    <Text size="sm" component={Link} to={`/filtering/check?name=${encodeURIComponent(s.name)}`} style={{ overflowWrap: "anywhere" }}>
                      {s.name}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">
                      {[
                        s.retry_bursts > 0 ? t("retried {{n}}× in a minute", { n: s.retry_bursts }) : "",
                        s.allowed_after_block > 0 ? t("allowed {{n}}× soon after a block", { n: s.allowed_after_block }) : "",
                      ]
                        .filter(Boolean)
                        .join(", ")}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{s.lists.map(label).join(", ")}</Text>
                  </Table.Td>
                  <Table.Td>
                    <DevicesPopover suspect={s} />
                  </Table.Td>
                  <Table.Td>{when(s.last_seen)}</Table.Td>
                  <Table.Td>
                    <Group gap="xs" wrap="nowrap" justify="flex-end">
                      <Button component={Link} to={suspectQueriesLink(s.name)} size="compact-xs" variant="subtle" aria-label={t("Show the blocked queries of {{name}}", { name: s.name })}>
                        {t("Show queries")}
                      </Button>
                      {modify && (
                        <Menu position="bottom-end" withinPortal>
                          <Menu.Target>
                            <Button size="compact-xs" variant="light" loading={quick.isPending && quick.variables?.domain === s.name}>
                              {t("Allow…")}
                            </Button>
                          </Menu.Target>
                          <Menu.Dropdown>
                            <Menu.Item onClick={() => allow(s.name)}>{t("For everyone")}</Menu.Item>
                            {s.groups.map((g) => (
                              <Menu.Item key={`g ${g}`} onClick={() => allow(s.name, { group: g })}>
                                {t("For group {{g}}", { g })}
                              </Menu.Item>
                            ))}
                            {s.clients.map((c) => (
                              <Menu.Item key={`c ${c}`} onClick={() => allow(s.name, { client: c })}>
                                {t("For client {{c}}", { c })}
                              </Menu.Item>
                            ))}
                          </Menu.Dropdown>
                        </Menu>
                      )}
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}
    </Card>
  );
}
