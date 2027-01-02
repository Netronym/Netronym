import { Badge, Button, Checkbox, Group, Modal, Select, Stack, Switch, Table, Tabs, Text, Textarea, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { IconSearch } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate, useSearchParams } from "react-router";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { confirmDelete, showError, showSaved } from "../../components/util";
import { ListInput } from "../../components/ListInput";
import { ForwarderQuickSelect } from "../../components/ForwarderQuickSelect";
import { fwdData } from "../../components/forwarders";
import { DnsblTab } from "./DnsblTab";
import { ZoneAliasesTab } from "./ZoneAliasesTab";

export const KINDS: { value: Schemas["Kind"]; label: string }[] = [
  { value: "primary", label: "Primary" },
  { value: "secondary", label: "Secondary" },
  { value: "stub", label: "Stub" },
  { value: "forwarder", label: "Conditional forwarder" },
  { value: "secondary_forwarder", label: "Secondary forwarder" },
  { value: "catalog", label: "Catalog" },
  { value: "secondary_catalog", label: "Secondary catalog" },
];

const TRANSFERRED = ["secondary", "stub", "secondary_forwarder", "secondary_catalog"];

export function kindLabel(kind: string) {
  return KINDS.find((k) => k.value === kind)?.label ?? kind;
}

function NewZoneModal({ opened, onClose }: { opened: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const form = useForm({
    initialValues: { name: "", kind: "primary" as Schemas["Kind"], primaries: [] as string[], forwarder: "", zone_file: "", ignore_soa_failure: false, catalog: "" },
    validate: {
      name: (v) => (v.trim() ? null : t("Enter the zone name")),
      primaries: (v, values) => (TRANSFERRED.includes(values.kind) && v.length === 0 ? t("Enter at least one primary server") : null),
    },
  });
  const zones = useQuery({ queryKey: ["zones"], queryFn: () => unwrap(api.GET("/zones")) });
  const create = useMutation({
    mutationFn: (v: typeof form.values) => {
      const options: Schemas["ZoneOptionsConfig"] = {};
      if (TRANSFERRED.includes(v.kind)) options.primary_name_servers = v.primaries;
      if (v.catalog) options.catalog = v.catalog;
      return unwrap(
        api.POST("/zones", {
          body: {
            name: v.name.trim(),
            kind: v.kind,
            options,
            forwarder: v.kind === "forwarder" && v.forwarder.trim() ? v.forwarder.trim() : null,
            zone_file: v.kind === "primary" && v.zone_file.trim() ? v.zone_file : null,
            ignore_soa_failure: v.ignore_soa_failure,
          },
        }),
      );
    },
    onSuccess: (z) => {
      void qc.invalidateQueries({ queryKey: ["zones"] });
      onClose();
      form.reset();
      navigate(`/zones/${encodeURIComponent(z.name)}`);
    },
    onError: showError,
  });
  const kind = form.values.kind;
  const catalogs = (zones.data ?? []).filter((z) => z.kind === "catalog").map((z) => z.name);
  return (
    <Modal opened={opened} onClose={onClose} title={t("Add a zone")} size="lg">
      <form onSubmit={form.onSubmit((v) => create.mutate(v))}>
        <Stack>
          <TextInput label={t("Zone name")} placeholder="example.com" {...form.getInputProps("name")} />
          <Select label={t("Type")} data={KINDS.map((k) => ({ value: k.value, label: t(k.label) }))} allowDeselect={false} {...form.getInputProps("kind")} />
          {TRANSFERRED.includes(kind) && (
            <>
              <ListInput label={t("Primary name servers")} placeholder="192.0.2.1, ns1.example.com:53" value={form.values.primaries} onChange={(v) => form.setFieldValue("primaries", v)} />
              {kind !== "secondary_forwarder" && kind !== "secondary_catalog" && (
                <Switch label={t("Create even if the primary does not answer now")} {...form.getInputProps("ignore_soa_failure", { type: "checkbox" })} />
              )}
            </>
          )}
          {kind === "forwarder" && (
            <>
              <TextInput label={t("Forwarder")} description={t("Protocol and address, e.g. udp 192.0.2.53 or https https://dns.example/dns-query")} {...form.getInputProps("forwarder")} />
              <ForwarderQuickSelect onPick={(p) => form.setFieldValue("forwarder", fwdData(p.proto, p.addresses[0]))} />
            </>
          )}
          {kind === "primary" && (
            <Textarea
              label={t("Zone file (optional)")}
              description={t("Start from these records instead of a new SOA and NS")}
              autosize
              minRows={3}
              maxRows={12}
              styles={{ input: { fontFamily: "monospace" } }}
              {...form.getInputProps("zone_file")}
            />
          )}
          {catalogs.length > 0 && kind !== "catalog" && kind !== "secondary_catalog" && (
            <Select label={t("Catalog zone")} placeholder={t("None")} data={catalogs} clearable {...form.getInputProps("catalog")} />
          )}
          <Group justify="flex-end">
            <Button type="submit" loading={create.isPending}>
              {t("Add a zone")}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function ZonesList() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const zones = useQuery({ queryKey: ["zones"], queryFn: () => unwrap(api.GET("/zones")) });
  const [opened, { open, close }] = useDisclosure();
  const [query, setQuery] = useState("");
  const list = useMemo(() => (zones.data ?? []).filter((z) => z.name.includes(query.trim().toLowerCase())), [zones.data, query]);
  const qc = useQueryClient();
  const [selected, setSelected] = useState<string[]>([]);
  const deletable = list.filter((z) => z.source !== "file").map((z) => z.name);
  const removeMany = useMutation({
    mutationFn: async (names: string[]) => {
      for (const zone of names) {
        await unwrap(api.DELETE("/zones/{zone}", { params: { path: { zone } } }));
      }
      return names.length;
    },
    onSuccess: (n) => {
      setSelected([]);
      showSaved(t("{{n}} zones deleted", { n }));
    },
    onError: showError,
    onSettled: () => void qc.invalidateQueries({ queryKey: ["zones"] }),
  });
  const canDelete = can("zones", "delete");
  return (
    <>
      <Group mb="md" justify="space-between">
        <TextInput leftSection={<IconSearch size={16} />} placeholder={t("Search zones")} value={query} onChange={(e) => setQuery(e.currentTarget.value)} maw={360} />
        <Group>
          {canDelete && selected.length > 0 && (
            <Button color="red" variant="light" loading={removeMany.isPending} onClick={() => confirmDelete(t("{{n}} zones", { n: selected.length }), () => removeMany.mutate(selected))}>
              {t("Delete {{n}} selected", { n: selected.length })}
            </Button>
          )}
          {can("zones", "modify") && <Button onClick={open}>{t("Add a zone")}</Button>}
        </Group>
      </Group>
      <Table.ScrollContainer minWidth={720}>
        <Table striped highlightOnHover>
          <Table.Thead>
            <Table.Tr>
              {canDelete && (
                <Table.Th w={40}>
                  <Checkbox
                    aria-label={t("Select every zone")}
                    checked={deletable.length > 0 && deletable.every((n) => selected.includes(n))}
                    indeterminate={selected.length > 0 && !deletable.every((n) => selected.includes(n))}
                    onChange={(e) => setSelected(e.currentTarget.checked ? deletable : [])}
                  />
                </Table.Th>
              )}
              <Table.Th>{t("Zone")}</Table.Th>
              <Table.Th>{t("Type")}</Table.Th>
              <Table.Th>{t("DNSSEC")}</Table.Th>
              <Table.Th>{t("Serial")}</Table.Th>
              <Table.Th>{t("Records")}</Table.Th>
              <Table.Th>{t("Status")}</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {list.map((z) => (
              <Table.Tr key={z.name}>
                {canDelete && (
                  <Table.Td>
                    {z.source !== "file" && (
                      <Checkbox
                        aria-label={t("Select {{zone}}", { zone: z.name })}
                        checked={selected.includes(z.name)}
                        onChange={(e) => setSelected(e.currentTarget.checked ? [...selected, z.name] : selected.filter((n) => n !== z.name))}
                      />
                    )}
                  </Table.Td>
                )}
                <Table.Td>
                  <Text component={Link} to={`/zones/${encodeURIComponent(z.name)}`} fw={500} c="blue">
                    {z.name}
                  </Text>
                  {z.catalog && (
                    <Text size="xs" c="dimmed">
                      {t("member of {{catalog}}", { catalog: z.catalog })}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  {t(kindLabel(z.kind))}
                  {z.source === "file" && (
                    <Badge ml="xs" size="xs" variant="outline">
                      {t("file")}
                    </Badge>
                  )}
                </Table.Td>
                <Table.Td>{z.dnssec === "unsigned" ? "—" : <Badge color="teal" variant="light">{z.dnssec.toUpperCase()}</Badge>}</Table.Td>
                <Table.Td>{z.serial ?? "—"}</Table.Td>
                <Table.Td>{z.records ?? "—"}</Table.Td>
                <Table.Td>{z.disabled ? <Badge color="gray">{t("disabled")}</Badge> : <Badge color="green" variant="light">{t("enabled")}</Badge>}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      {zones.data?.length === 0 && (
        <Text c="dimmed" ta="center" mt="xl">
          {t("No zones yet.")}
        </Text>
      )}
      <NewZoneModal opened={opened} onClose={close} />
    </>
  );
}

export function ZonesPage() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const tab = ["aliases", "dnsbl"].includes(params.get("tab") ?? "") ? (params.get("tab") as string) : "zones";
  return (
    <>
      <PageHeader title={t("Zones")} description={t("The zones this server answers for, and zones it forwards or transfers.")} />
      <Tabs value={tab} onChange={(v) => setParams(v && v !== "zones" ? { tab: v } : {})} keepMounted={false}>
        <Tabs.List mb="md">
          <Tabs.Tab value="zones">{t("Zones")}</Tabs.Tab>
          <Tabs.Tab value="aliases">{t("Aliases")}</Tabs.Tab>
          <Tabs.Tab value="dnsbl">{t("DNSBL")}</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="zones">
          <ZonesList />
        </Tabs.Panel>
        <Tabs.Panel value="aliases">
          <ZoneAliasesTab />
        </Tabs.Panel>
        <Tabs.Panel value="dnsbl">
          <DnsblTab />
        </Tabs.Panel>
      </Tabs>
    </>
  );
}
