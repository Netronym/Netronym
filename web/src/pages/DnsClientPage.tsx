import { Alert, Badge, Button, Card, Code, Group, Select, Stack, Switch, Table, Text, TextInput, Title } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../api/client";
import { PageHeader } from "../components/PageHeader";
import { ForwarderQuickSelect } from "../components/ForwarderQuickSelect";
import { useAuth } from "../auth";
import { showError, showSaved } from "../components/util";

function Section({ title, records }: { title: string; records: Schemas["AnswerRecord"][] }) {
  if (!records.length) return null;
  return (
    <>
      <Text fw={600} size="sm" mt="sm">
        {title}
      </Text>
      <Table verticalSpacing={2}>
        <Table.Tbody>
          {records.map((r, i) => (
            <Table.Tr key={i}>
              <Table.Td>
                <Text size="sm" ff="monospace">
                  {r.name}
                </Text>
              </Table.Td>
              <Table.Td>{r.ttl}</Table.Td>
              <Table.Td>
                <Badge size="sm" variant="light">
                  {r.type}
                </Badge>
              </Table.Td>
              <Table.Td>
                <Text size="sm" ff="monospace" style={{ wordBreak: "break-all" }}>
                  {r.rdata}
                </Text>
              </Table.Td>
              <Table.Td>{r.dnssec && <Badge size="xs" color={r.dnssec === "secure" ? "teal" : "gray"}>{r.dnssec}</Badge>}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </>
  );
}

export function DnsClientPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const form = useForm({ initialValues: { server: "this", name: "", type: "A", protocol: "", dnssec: false, recursion: true, ecs: "" } });
  const body = (v: typeof form.values, importZone: string | null = null) => ({
    server: v.server.trim(),
    name: v.name.trim(),
    type: v.type,
    protocol: v.protocol || null,
    dnssec: v.dnssec,
    recursion: v.recursion,
    ecs: v.ecs.trim() || null,
    import_zone: importZone,
  });
  const query = useMutation({
    mutationFn: (v: typeof form.values) => unwrap(api.POST("/tools/dns-query", { body: body(v) })),
    onError: showError,
  });
  const canImport = can("zones", "modify");
  const zones = useQuery({ queryKey: ["zones"], queryFn: () => unwrap(api.GET("/zones")), enabled: canImport });
  const [importZone, setImportZone] = useState<string | null>(null);
  const importAnswer = useMutation({
    mutationFn: (zone: string) => unwrap(api.POST("/tools/dns-query", { body: body(form.values, zone) })),
    onSuccess: (r) => {
      if (r.import_errors?.length) showError(r.import_errors.join("; "));
      else showSaved(t("{{n}} records imported", { n: r.imported ?? 0 }));
    },
    onError: showError,
  });
  const [keyName, setKeyName] = useState("");
  const tsig = useMutation({ mutationFn: () => unwrap(api.POST("/tools/tsig-key", { body: { name: keyName.trim() } })), onError: showError });
  const r = query.data;
  return (
    <>
      <PageHeader title={t("DNS client")} description={t("Query this server, or any name server, and see the full answer.")} />
      <Stack maw={960}>
        <Card withBorder>
          <form onSubmit={form.onSubmit((v) => query.mutate(v))}>
            <Group align="flex-end" wrap="wrap">
              <TextInput label={t("Server")} description={t("this, 1.1.1.1, tls://dns.quad9.net, https://…")} w={260} {...form.getInputProps("server")} />
              <ForwarderQuickSelect
                w={220}
                onPick={(p) => {
                  form.setFieldValue("server", p.addresses[0]);
                  form.setFieldValue("protocol", "");
                }}
              />
              <TextInput label={t("Name")} placeholder="example.com" w={220} required {...form.getInputProps("name")} />
              <Select label={t("Type")} w={110} data={["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "PTR", "CAA", "HTTPS", "DNSKEY", "DS", "ANY"]} searchable allowDeselect={false} {...form.getInputProps("type")} />
              <Select label={t("Protocol")} w={110} placeholder={t("Auto")} data={["udp", "tcp", "tls", "https", "quic"]} clearable {...form.getInputProps("protocol")} />
              <Button type="submit" loading={query.isPending}>
                {t("Query")}
              </Button>
            </Group>
            <Group mt="sm">
              <Switch label={t("DNSSEC records")} {...form.getInputProps("dnssec", { type: "checkbox" })} />
              <Switch label={t("Recursion desired")} {...form.getInputProps("recursion", { type: "checkbox" })} />
              <TextInput size="xs" label={t("Client subnet (ECS)")} placeholder="192.0.2.0/24" w={180} {...form.getInputProps("ecs")} />
            </Group>
          </form>
        </Card>
        {r && (
          <Card withBorder>
            <Group gap="xs">
              <Badge color={r.rcode === "NOERROR" ? "green" : "red"}>{r.rcode}</Badge>
              {r.flags.map((f) => (
                <Badge key={f} variant="outline" size="sm">
                  {f}
                </Badge>
              ))}
              <Text size="sm" c="dimmed">
                {r.server} · {r.protocol} · {r.rtt_ms.toFixed(1)} ms · {r.size} {t("bytes")}
              </Text>
            </Group>
            {r.extended_errors.map((e) => (
              <Alert key={e.code} mt="sm" color="yellow">
                EDE {e.code}
                {e.text && `: ${e.text}`}
              </Alert>
            ))}
            <Section title={t("Answer")} records={r.answer} />
            <Section title={t("Authority")} records={r.authority} />
            <Section title={t("Additional")} records={r.additional} />
            {canImport && r.answer.length > 0 && (
              <Group mt="md" align="flex-end">
                <Select
                  label={t("Import the answer into a zone")}
                  placeholder={t("Primary zone")}
                  w={260}
                  searchable
                  data={(zones.data ?? []).filter((z) => z.kind === "primary").map((z) => z.name)}
                  value={importZone}
                  onChange={setImportZone}
                />
                <Button variant="default" disabled={!importZone} loading={importAnswer.isPending} onClick={() => importZone && importAnswer.mutate(importZone)}>
                  {t("Import")}
                </Button>
              </Group>
            )}
          </Card>
        )}
        <Card withBorder>
          <Title order={5} mb="xs">
            {t("Generate a TSIG key")}
          </Title>
          <Group align="flex-end">
            <TextInput label={t("Key name")} placeholder="xfr.example.com" value={keyName} onChange={(e) => setKeyName(e.currentTarget.value)} />
            <Button variant="default" disabled={!keyName.trim()} loading={tsig.isPending} onClick={() => tsig.mutate()}>
              {t("Generate")}
            </Button>
          </Group>
          {tsig.data && (
            <Code block mt="sm">
              {`[[tsig_key]]\nname = "${tsig.data.name}"\nalgorithm = "${tsig.data.algorithm}"\nsecret = "${tsig.data.secret}"`}
            </Code>
          )}
        </Card>
      </Stack>
    </>
  );
}
