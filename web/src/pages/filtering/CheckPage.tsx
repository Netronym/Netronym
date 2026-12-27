import { Alert, Badge, Button, Card, Code, Group, Select, Stack, Table, Text, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../../api/client";
import { PageHeader } from "../../components/PageHeader";
import { showError } from "../../components/util";

const REASONS: Record<string, { color: string; label: string }> = {
  not_filtered: { color: "gray", label: "Not filtered" },
  allow_list: { color: "green", label: "Allowed by a rule" },
  block_list: { color: "red", label: "Blocked by a rule" },
  rewritten_rule: { color: "blue", label: "Rewritten by a $dnsrewrite rule" },
  rewritten: { color: "blue", label: "Rewritten (DNS rewrites)" },
  rewritten_hosts: { color: "blue", label: "Answered from a hosts file" },
  blocked_service: { color: "red", label: "Blocked service" },
  safe_search: { color: "yellow", label: "Safe search" },
};

export function CheckPage() {
  const { t } = useTranslation();
  const form = useForm({
    initialValues: { name: "", type: "A", client: "", client_id: "" },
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
  const r = check.data;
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
                      <Table.Td>{m.source}</Table.Td>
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
    </>
  );
}
