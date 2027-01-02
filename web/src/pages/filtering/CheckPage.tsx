import { Alert, Badge, Button, Card, Code, Group, Select, Stack, Table, Text, TextInput, Title, Tooltip } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router";
import { api, unwrap } from "../../api/client";
import { PageHeader } from "../../components/PageHeader";
import { blockingModeName, showError, when } from "../../components/util";

const REASONS: Record<string, { color: string; label: string }> = {
  not_filtered: { color: "gray", label: "Not filtered" },
  allow_list: { color: "green", label: "Allowed by a rule" },
  block_list: { color: "red", label: "Blocked by a rule" },
  rewritten_rule: { color: "blue", label: "Rewritten by a $dnsrewrite rule" },
  rewritten: { color: "blue", label: "Rewritten (DNS rewrites)" },
  rewritten_hosts: { color: "blue", label: "Answered from a hosts file" },
  blocked_service: { color: "red", label: "Blocked service" },
  safe_search: { color: "yellow", label: "Safe search" },
  paused: { color: "orange", label: "Not filtered: protection paused" },
};

export function CheckPage() {
  const { t } = useTranslation();
  const [params] = useSearchParams();
  const form = useForm({
    initialValues: { name: params.get("name") ?? "", type: params.get("type") ?? "A", client: params.get("client") ?? "", client_id: params.get("client_id") ?? "" },
    validate: { name: (v) => (v.trim() ? null : t("Enter a domain name")) },
  });
  const check = useMutation({
    mutationFn: (v: typeof form.values) =>
      unwrap(
        api.GET("/filtering/check", {
          params: { query: { name: v.name.trim(), type: v.type, client: v.client.trim() || undefined, client_id: v.client_id.trim() || undefined } },
        }),
      ),
    onError: showError,
  });
  useEffect(() => {
    if (params.get("name")) check.mutate(form.values);
    // Only for a link opened with a name (from the query log).
  }, []);
  const r = check.data;
  const effective = useQuery({
    queryKey: ["effective", r?.client ?? null, r?.group ?? null],
    queryFn: () => unwrap(api.GET("/filtering/effective", { params: { query: { client: r?.client ?? undefined, group: r?.group ?? undefined } } })),
    enabled: !!r,
  });
  const reason = r ? (REASONS[r.reason] ?? { color: "gray", label: r.reason }) : null;
  return (
    <>
      <PageHeader title={t("Check a name")} description={t("See what filtering does with a query, for a given client, and which rule decides.")} />
      <Card withBorder padding="lg" maw={900}>
        <form onSubmit={form.onSubmit((v) => check.mutate(v))}>
          <Group align="flex-end" wrap="wrap">
            <TextInput label={t("Domain name")} placeholder="ads.example.com" w={260} {...form.getInputProps("name")} />
            <Select label={t("Type")} w={110} data={["A", "AAAA", "HTTPS", "CNAME", "MX", "TXT", "PTR", "SRV"]} allowDeselect={false} {...form.getInputProps("type")} />
            <TextInput label={t("Client address")} placeholder="192.168.1.20" w={170} {...form.getInputProps("client")} />
            <TextInput label={t("ClientID")} placeholder={t("optional")} w={140} {...form.getInputProps("client_id")} />
            <Button type="submit" loading={check.isPending}>
              {t("Check")}
            </Button>
          </Group>
        </form>
      </Card>
      {r && reason && (
        <Card withBorder padding="lg" mt="md" maw={900}>
          <Stack gap="sm">
            <Group>
              <Badge size="lg" color={reason.color}>
                {t(reason.label)}
              </Badge>
              {r.blocked && <Text c="red" fw={500}>{t("The query is blocked")}</Text>}
            </Group>
            {r.reason === "paused" && (
              <Text size="sm">{t("Paused for this {{by}} until {{time}}", { by: t(r.paused_by ?? "global"), time: when(r.paused_until) })}</Text>
            )}
            <Text size="sm">
              {t("Client")}: <b>{r.client ?? t("not a persistent client")}</b> · {t("Group")}: <b>{r.group ?? t("none (global settings)")}</b>
            </Text>
            {r.service && <Text size="sm">{t("Service")}: <b>{r.service}</b></Text>}
            {r.cname && <Text size="sm">CNAME: <Code>{r.cname}</Code></Text>}
            {r.addresses && r.addresses.length > 0 && <Text size="sm">{t("Addresses")}: <Code>{r.addresses.join(", ")}</Code></Text>}
            {r.rewrite_rcode && (
              <Text size="sm">
                $dnsrewrite: <Code>{r.rewrite_rcode}</Code> {(r.rewrite_records ?? []).map((x) => <Code key={x}>{x}</Code>)}
              </Text>
            )}
            {(r.trial_lists ?? []).length > 0 && (
              <Alert color="yellow" title={t("Trial lists would block this: {{lists}}", { lists: r.trial_lists.map((x) => x.source).join(", ") })}>
                {t("They never block; they only count.")}
              </Alert>
            )}
            {r.rules.length > 0 ? (
              <Table>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>{t("Rule")}</Table.Th>
                    <Table.Th>{t("From")}</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {r.rules.map((m) => (
                    <Table.Tr key={`${m.list_id} ${m.text}`}>
                      <Table.Td>
                        <Code>{m.text}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4}>
                          <Badge variant="light" color={r.blocked ? "red" : "gray"}>
                            {m.source}
                          </Badge>
                          {(m.also ?? []).map((a) => (
                            <Badge key={a.list_id} variant="light" color={r.blocked ? "red" : "gray"}>
                              {a.source}
                            </Badge>
                          ))}
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            ) : (
              <Alert variant="light">{t("No rule matched.")}</Alert>
            )}
          </Stack>
        </Card>
      )}
      {r && effective.data && (
        <Card withBorder padding="lg" mt="md" maw={900} data-testid="effective">
          <Title order={5}>{t("Settings this client gets")}</Title>
          <Text size="xs" c="dimmed" mb="sm">
            {t("After inheritance: its own settings, then its group's, then the global ones.")}
          </Text>
          <Group gap="xs">
            <Badge variant="light" color={effective.data.filtering ? "green" : "gray"}>
              {effective.data.filtering ? t("filtering on") : t("filtering off")}
            </Badge>
            <Badge variant="light">{t("{{n}} filter lists", { n: effective.data.lists.length })}</Badge>
            <Badge variant="light">{t("{{n}} services blocked", { n: effective.data.blocked_services.length })}</Badge>
            <Badge variant="light">
              {t("blocking")}: {blockingModeName(effective.data.blocking_mode.mode, t)}, {t("TTL {{n}} s", { n: effective.data.blocked_response_ttl })}
            </Badge>
            {effective.data.safe_search.enabled && <Badge variant="light">{t("safe search")}</Badge>}
            <Badge variant="light">
              {t("upstreams")}: {effective.data.upstreams?.join(", ") || t("the server's forwarders")}
            </Badge>
            {!effective.data.query_log && <Badge variant="light" color="gray">{t("not logged")}</Badge>}
            {effective.data.paused && (
              <Badge variant="light" color="orange">
                {t("paused until {{time}} ({{by}})", { time: when(effective.data.paused_until), by: t(effective.data.paused_by ?? "global") })}
              </Badge>
            )}
          </Group>
        </Card>
      )}
      {r && (
        <Card withBorder padding="lg" mt="md" maw={900}>
          <Title order={5}>{t("Every rule for this name, in every list")}</Title>
          <Text size="xs" c="dimmed" mb="sm">
            {t("Including lists this client doesn't use (outlined), so you can see which lists would block it for others, or which to drop.")}
          </Text>
          {(r.traced ?? []).length === 0 ? (
            <Text size="sm" c="dimmed">
              {t("No list has a rule for this name.")}
            </Text>
          ) : (
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t("Rule")}</Table.Th>
                  <Table.Th>{t("Lists")}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {r.traced.map((x) => (
                  <Table.Tr key={x.text}>
                    <Table.Td>
                      <Code>{x.text}</Code>
                      {x.allow && (
                        <Badge ml="xs" size="xs" color="green" variant="light">
                          {t("allow")}
                        </Badge>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        {x.lists.map((l) => (
                          <Tooltip key={l.list_id} label={l.trial ? t("Trial list: counted, never blocks") : l.applies ? t("Used by this client") : t("Not used by this client")}>
                            <Badge variant={l.applies ? "light" : "outline"} color={l.trial ? "yellow" : l.applies ? (x.allow ? "green" : "red") : "gray"}>
                              {l.source}
                            </Badge>
                          </Tooltip>
                        ))}
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}
        </Card>
      )}
    </>
  );
}
