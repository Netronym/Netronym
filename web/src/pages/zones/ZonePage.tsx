import { ActionIcon, Alert, Anchor, Autocomplete, Badge, Button, Card, Checkbox, Code, Group, Modal, NumberInput, Select, SimpleGrid, Stack, Switch, Table, Tabs, Text, Textarea, TextInput, Title, Tooltip } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { IconArrowsExchange, IconCopy, IconDownload, IconHistory, IconPencil, IconRefresh, IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { Link, useNavigate, useParams } from "react-router";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { ZoneAccessTab } from "./ZoneAccessTab";
import { KindRecordFields } from "./KindRecordFields";
import { kindByLabel, RECORD_KINDS, recordTypeLabel, UNKNOWN_LABEL } from "./recordkinds/registry";
import { apiFetch, saveBlob } from "../../components/download";
import { PageHeader } from "../../components/PageHeader";
import { durationLabel } from "../../components/pause";
import { confirmDelete, showError, showSaved } from "../../components/util";
import { kindLabel } from "./ZonesPage";
import { ListInput } from "../../components/ListInput";
import { ForwarderQuickSelect } from "../../components/ForwarderQuickSelect";
import { fwdData } from "../../components/forwarders";
import { ipKey } from "../../components/tablesort";

type Record = Schemas["RecordOut"];
type Zone = Schemas["ZoneDetails"];

const TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA", "PTR", "HTTPS", "SVCB", "DNAME", "ANAME", "FWD", "SSHFP", "TLSA", "NAPTR", "DS", "URI", "SOA", "RP", "HINFO", "SPF", "AFSDB", "SMIMEA", "OPENPGPKEY", "LOC", "CERT"];

function useZone(name: string) {
  return useQuery({ queryKey: ["zone", name], queryFn: () => unwrap(api.GET("/zones/{zone}", { params: { path: { zone: name } } })) });
}

/** The owner relative to the zone, for forms. */
function relative(owner: string, zone: string) {
  if (owner === zone) return "@";
  return owner.endsWith(`.${zone}`) ? owner.slice(0, -zone.length - 1) : owner;
}

/** The address a reverse-zone record name stands for (`20.70.168.192.in-addr.arpa.` →
 * `192.168.70.20`), or `null` for other names and partial addresses. */
export function reverseAddress(name: string): string | null {
  const m = /^((?:\d{1,3}\.){4})in-addr\.arpa\.?$/i.exec(name);
  if (!m) return null;
  return m[1].slice(0, -1).split(".").reverse().join(".");
}

/** In a reverse (in-addr.arpa) zone, records by the address they stand for, numerically (the
 * zone's own name first); other zones keep the server's order. */
export function sortReverseRecords<R extends { name: string }>(zone: string, records: R[]): R[] {
  if (!/in-addr\.arpa\.?$/i.test(zone)) return records;
  const key = (r: R) => {
    const a = reverseAddress(r.name);
    return a ? `1${ipKey(a)}` : `0${r.name}`;
  };
  return records.map((r, i) => ({ r, i, k: key(r) })).sort((x, y) => x.k.localeCompare(y.k) || x.i - y.i).map((x) => x.r);
}

function RecordModal({ zone, record, opened, onClose }: { zone: string; record: Record | null; opened: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const form = useForm({
    initialValues: { name: "@", type: "A", kind: null as string | null, typeText: "A", ttl: "", rdata: "", comments: "", disabled: false, glue: [] as string[], hint4: false, hint6: false, ptr: false, createPtrZone: false },
    validate: { rdata: (v) => (v.trim() ? null : t("Enter the record data")) },
  });
  useEffect(() => {
    if (!opened) return;
    form.setValues(
      record
        ? {
            name: relative(record.name, zone),
            type: record.type,
            kind: record.kind ?? null,
            typeText: recordTypeLabel(record, t),
            ttl: String(record.ttl),
            rdata: record.rdata,
            comments: record.comments ?? "",
            disabled: record.disabled,
            glue: record.glue ?? [],
            hint4: record.auto_ipv4_hint ?? false,
            hint6: record.auto_ipv6_hint ?? false,
            ptr: false,
            createPtrZone: false,
          }
        : { name: "@", type: "A", kind: null, typeText: "A", ttl: "", rdata: "", comments: "", disabled: false, glue: [], hint4: false, hint6: false, ptr: false, createPtrZone: false },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [opened, record]);
  const kinds = useQuery({ queryKey: ["record-kinds"], queryFn: () => unwrap(api.GET("/record-kinds")), enabled: can("zones") });
  const kindOptions = RECORD_KINDS.filter((k) => !kinds.data || kinds.data.kinds.some((x) => x.id === k.id)).map((k) => t(k.label));
  /** What the type field says: a record kind's name is an APP record of that kind; anything else
   * is the type itself (typing APP opens the raw data editor). */
  const setTypeText = (text: string) => {
    const k = kindByLabel(text) ?? RECORD_KINDS.find((x) => t(x.label).toLowerCase() === text.trim().toLowerCase());
    if (k) form.setValues({ typeText: text, type: "APP", kind: k.id });
    else if (text.trim() === UNKNOWN_LABEL) form.setValues({ typeText: text, type: "APP", kind: null });
    else form.setValues({ typeText: text, type: text.trim().toUpperCase(), kind: null });
  };
  const save = useMutation({
    mutationFn: (v: typeof form.values) => {
      const body: Schemas["RecordIn"] = {
        name: v.name.trim() || "@",
        type: v.type,
        ttl: v.ttl.trim() === "" ? null : Number(v.ttl),
        rdata: v.rdata.trim(),
        comments: v.comments,
        disabled: v.disabled,
        glue: v.type === "NS" ? v.glue : [],
        auto_ipv4_hint: (v.type === "SVCB" || v.type === "HTTPS") && v.hint4,
        auto_ipv6_hint: (v.type === "SVCB" || v.type === "HTTPS") && v.hint6,
        ptr: !record && (v.type === "A" || v.type === "AAAA") && v.ptr,
        create_ptr_zone: v.ptr && v.createPtrZone,
      };
      const path = { zone };
      return record
        ? unwrap(api.PUT("/zones/{zone}/records", { params: { path }, body: { old: { name: record.name, type: record.type, rdata: record.rdata }, new: body } }))
        : unwrap(api.POST("/zones/{zone}/records", { params: { path }, body }));
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["records", zone] });
      void qc.invalidateQueries({ queryKey: ["zone", zone] });
      onClose();
    },
    onError: showError,
  });
  return (
    <Modal opened={opened} onClose={onClose} title={record ? t("Edit record") : t("Add a record")} size="lg">
      <form onSubmit={form.onSubmit((v) => save.mutate(v))}>
        <Stack>
          <Group grow align="flex-start">
            <TextInput label={t("Name")} description={t("@ for the zone itself")} rightSection={<Text size="xs" c="dimmed" pr="xs">.{zone}</Text>} rightSectionWidth={Math.min(200, zone.length * 7 + 20)} {...form.getInputProps("name")} />
            <Autocomplete
              label={t("Type")}
              description={t("A record type (A, MX, …) or TYPEnnn")}
              data={[
                { group: t("Record types"), items: TYPES },
                { group: t("Built-in"), items: kindOptions },
              ]}
              disabled={!!record}
              value={form.values.typeText}
              onChange={setTypeText}
            />
            <TextInput label={t("TTL (seconds)")} placeholder={t("Default")} inputMode="numeric" {...form.getInputProps("ttl")} />
          </Group>
          {form.values.type === "APP" ? (
            <KindRecordFields
              key={`${record?.rdata ?? "new"}|${form.values.kind ?? ""}`}
              kind={form.values.kind}
              initial={record?.type === "APP" ? (record.data as { appName?: string; classPath?: string; data?: string }) : undefined}
              onChange={(v) => form.setFieldValue("rdata", v)}
            />
          ) : (
            <TextInput label={t("Data")} description={t("As in a zone file, e.g. 192.0.2.1, 10 mail, \"text\"")} styles={{ input: { fontFamily: "monospace" } }} {...form.getInputProps("rdata")} />
          )}
          {form.values.type === "FWD" && <ForwarderQuickSelect onPick={(p) => form.setFieldValue("rdata", fwdData(p.proto, p.addresses[0]))} />}
          {form.values.type === "NS" && (
            <ListInput sort label={t("Glue addresses")} description={t("The name server's addresses, when it is inside this zone")} placeholder="192.0.2.53" value={form.values.glue} onChange={(v) => form.setFieldValue("glue", v)} />
          )}
          {(form.values.type === "SVCB" || form.values.type === "HTTPS") && (
            <Group>
              <Checkbox label={t("Fill IPv4 hints automatically")} {...form.getInputProps("hint4", { type: "checkbox" })} />
              <Checkbox label={t("Fill IPv6 hints automatically")} {...form.getInputProps("hint6", { type: "checkbox" })} />
            </Group>
          )}
          {!record && (form.values.type === "A" || form.values.type === "AAAA") && (
            <Group>
              <Checkbox label={t("Add the reverse (PTR) record")} {...form.getInputProps("ptr", { type: "checkbox" })} />
              {form.values.ptr && <Checkbox label={t("Create the reverse zone if needed")} {...form.getInputProps("createPtrZone", { type: "checkbox" })} />}
            </Group>
          )}
          <TextInput label={t("Comments")} {...form.getInputProps("comments")} />
          <Switch label={t("Disabled (kept but not answered)")} {...form.getInputProps("disabled", { type: "checkbox" })} />
          <Group justify="flex-end">
            <Button type="submit" loading={save.isPending}>
              {t("Save")}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function RecordsTab({ zone, editable, canDelete }: { zone: string; editable: boolean; canDelete: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [type, setType] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const records = useQuery({ queryKey: ["records", zone], queryFn: () => unwrap(api.GET("/zones/{zone}/records", { params: { path: { zone } } })) });
  const [opened, { open, close }] = useDisclosure();
  const [editing, setEditing] = useState<Record | null>(null);
  const remove = useMutation({
    mutationFn: (r: Record) => unwrap(api.DELETE("/zones/{zone}/records", { params: { path: { zone } }, body: { name: r.name, type: r.type, rdata: r.rdata } })),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["records", zone] });
      void qc.invalidateQueries({ queryKey: ["zone", zone] });
    },
    onError: showError,
  });
  const list = sortReverseRecords(zone, (records.data ?? []).filter((r) => (!type || recordTypeLabel(r, t) === type) && (!filter || r.name.includes(filter.toLowerCase()))));
  const types = [...new Set((records.data ?? []).map((r) => recordTypeLabel(r, t)))].sort();
  const modify = editable;
  return (
    <>
      <Group mb="sm" justify="space-between">
        <Group>
          <TextInput placeholder={t("Filter by name")} value={filter} onChange={(e) => setFilter(e.currentTarget.value)} />
          <Select placeholder={t("All types")} data={types} value={type} onChange={setType} clearable w={140} />
        </Group>
        {modify && (
          <Button
            onClick={() => {
              setEditing(null);
              open();
            }}
          >
            {t("Add a record")}
          </Button>
        )}
      </Group>
      <Table.ScrollContainer minWidth={760}>
        <Table striped highlightOnHover verticalSpacing={4}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Name")}</Table.Th>
              <Table.Th>{t("Type")}</Table.Th>
              <Table.Th>TTL</Table.Th>
              <Table.Th>{t("Data")}</Table.Th>
              <Table.Th>{t("Last used")}</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {list.map((r) => (
              <Table.Tr key={`${r.name} ${r.type} ${r.rdata}`} opacity={r.disabled ? 0.5 : 1}>
                <Table.Td>
                  <Text size="sm" ff="monospace">
                    {relative(r.name, zone)}
                  </Text>
                </Table.Td>
                <Table.Td>
                  <Badge variant="light" size="sm" title={r.type === "APP" ? "APP" : undefined}>
                    {recordTypeLabel(r, t)}
                  </Badge>
                </Table.Td>
                <Table.Td>{r.ttl}</Table.Td>
                <Table.Td>
                  <Text size="sm" ff="monospace" style={{ wordBreak: "break-all" }}>
                    {r.rdata}
                  </Text>
                  {r.comments && (
                    <Text size="xs" c="dimmed">
                      {r.comments}
                    </Text>
                  )}
                  {(r.glue?.length ?? 0) > 0 && (
                    <Text size="xs" c="dimmed">
                      {t("glue: {{list}}", { list: r.glue?.join(", ") })}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td style={{ whiteSpace: "nowrap" }}>
                  <Text size="xs" c="dimmed">
                    {r.last_used ? new Date(r.last_used * 1000).toLocaleString() : "—"}
                  </Text>
                </Table.Td>
                <Table.Td>
                  {modify && r.type !== "RRSIG" && r.type !== "NSEC" && r.type !== "NSEC3" && r.type !== "DNSKEY" && (
                    <Group gap={4} wrap="nowrap" justify="flex-end">
                      <ActionIcon
                        variant="subtle"
                        aria-label={t("Edit")}
                        onClick={() => {
                          setEditing(r);
                          open();
                        }}
                      >
                        <IconPencil size={16} />
                      </ActionIcon>
                      {r.type !== "SOA" && canDelete && (
                        <ActionIcon variant="subtle" color="red" aria-label={t("Delete")} onClick={() => confirmDelete(`${r.type} ${relative(r.name, zone)}`, () => remove.mutate(r))}>
                          <IconTrash size={16} />
                        </ActionIcon>
                      )}
                    </Group>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      <RecordModal zone={zone} record={editing} opened={opened} onClose={close} />
    </>
  );
}

/** The ways a zone's access options can be set, as the API names them. */
const ACCESS_LABELS: { [value: string]: string } = {
  allow: "Allow",
  deny: "Deny",
  none: "None",
  "allow-only-private-networks": "Allow only private networks",
  "allow-only-zone-name-servers": "Allow only the zone's name servers",
  "use-specified-network-acl": "Use the networks listed below",
  "allow-zone-name-servers-and-use-specified-network-acl": "Allow the zone's name servers and the networks listed below",
  "zone-name-servers": "The zone's name servers",
  "specified-name-servers": "The name servers listed below",
  "both-zone-and-specified-name-servers": "The zone's name servers and those listed below",
  "separate-name-servers-for-catalog-and-member-zones": "Separate name servers for catalog and member zones",
};

/** The dropdown entries for `values`, each named in words. */
function accessOptions(values: string[], t: TFunction) {
  return values.map((value) => ({ value, label: ACCESS_LABELS[value] ? t(ACCESS_LABELS[value]) : value }));
}

/** DNSSEC algorithm numbers by name (RFC 8624 and the IANA registry). */
const DNSSEC_ALGORITHMS: { [n: number]: string } = {
  5: "RSASHA1",
  7: "RSASHA1-NSEC3-SHA1",
  8: "RSASHA256",
  10: "RSASHA512",
  13: "ECDSAP256SHA256",
  14: "ECDSAP384SHA384",
  15: "ED25519",
  16: "ED448",
};

/** "ECDSAP256SHA256 (13)"; the bare number when the algorithm is not known. */
export function algorithmLabel(n: number): string {
  return DNSSEC_ALGORITHMS[n] ? `${DNSSEC_ALGORITHMS[n]} (${n})` : String(n);
}

const QUERY_ACCESS = ["allow", "deny", "allow-only-private-networks", "allow-only-zone-name-servers", "use-specified-network-acl", "allow-zone-name-servers-and-use-specified-network-acl"];
const TRANSFER = ["deny", "allow", "allow-only-zone-name-servers", "use-specified-network-acl", "allow-zone-name-servers-and-use-specified-network-acl"];
const NOTIFY = ["none", "zone-name-servers", "specified-name-servers", "both-zone-and-specified-name-servers", "separate-name-servers-for-catalog-and-member-zones"];

function OptionsTab({ zone, editable }: { zone: Zone; editable: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const o = zone.options;
  const [draft, setDraft] = useState<Schemas["ZoneOptionsConfig"]>({});
  useEffect(() => setDraft({}), [zone]);
  const value = <K extends keyof Schemas["ZoneOptionsConfig"]>(k: K, current: unknown) => (k in draft ? draft[k] : current) as never;
  const set = (patch: Partial<Schemas["ZoneOptionsConfig"]>) => setDraft({ ...draft, ...patch });
  const save = useMutation({
    mutationFn: (body: Schemas["ZoneUpdate"]) => unwrap(api.PATCH("/zones/{zone}", { params: { path: { zone: zone.name } }, body })),
    onSuccess: (z) => {
      qc.setQueryData<Schemas["ZoneView"]>(["zone", zone.name], (old) => (old ? { ...old, ...z } : old));
      void qc.invalidateQueries({ queryKey: ["zones"] });
      showSaved();
    },
    onError: showError,
  });
  const transferred = zone.refresh != null;
  return (
    <Stack maw={820}>
      <Card withBorder>
        <Group justify="space-between">
          <div>
            <Text fw={500}>{zone.disabled ? t("The zone is disabled") : t("The zone is enabled")}</Text>
            <Text size="sm" c="dimmed">
              {t("A disabled zone is not answered.")}
            </Text>
          </div>
          {editable && (
            <Button variant="light" color={zone.disabled ? "green" : "orange"} onClick={() => save.mutate({ disabled: !zone.disabled })}>
              {zone.disabled ? t("Enable") : t("Disable")}
            </Button>
          )}
        </Group>
      </Card>
      <Card withBorder>
        <Stack>
          <Select label={t("Query access")} data={accessOptions(QUERY_ACCESS, t)} value={value("query_access", o.query_access)} onChange={(v) => set({ query_access: v })} disabled={!editable} />
          <ListInput label={t("Query access networks")} description={t("Used by the options that name networks. Put ! before an entry to deny it, e.g. 192.168.0.0/16, !192.168.1.1")} value={value("query_access_acl", o.query_access_acl)} onChange={(v) => set({ query_access_acl: v })} disabled={!editable} />
          {!transferred || zone.kind === "secondary" ? (
            <>
              <Select label={t("Zone transfer")} data={accessOptions(TRANSFER, t)} value={value("zone_transfer", o.zone_transfer)} onChange={(v) => set({ zone_transfer: v })} disabled={!editable} />
              <ListInput label={t("Zone transfer networks")} value={value("zone_transfer_acl", o.zone_transfer_acl)} onChange={(v) => set({ zone_transfer_acl: v })} disabled={!editable} />
              <ListInput sort label={t("Zone transfer TSIG keys")} value={value("zone_transfer_tsig_key_names", o.zone_transfer_tsig_key_names)} onChange={(v) => set({ zone_transfer_tsig_key_names: v })} disabled={!editable} />
              <Select label={t("NOTIFY")} data={accessOptions(NOTIFY, t)} value={value("notify", o.notify)} onChange={(v) => set({ notify: v })} disabled={!editable} />
              <ListInput label={t("NOTIFY name servers")} value={value("notify_name_servers", o.notify_name_servers)} onChange={(v) => set({ notify_name_servers: v })} disabled={!editable} />
            </>
          ) : null}
          {zone.kind === "primary" && (
            <>
              <Select label={t("Dynamic updates (RFC 2136)")} data={accessOptions(TRANSFER, t)} value={value("update", o.update)} onChange={(v) => set({ update: v })} disabled={!editable} />
              <ListInput label={t("Dynamic update networks")} value={value("update_acl", o.update_acl)} onChange={(v) => set({ update_acl: v })} disabled={!editable} />
              <Switch label={t("Publish a ZONEMD digest (RFC 8976)")} checked={value("publish_zonemd", o.publish_zonemd)} onChange={(e) => set({ publish_zonemd: e.currentTarget.checked })} disabled={!editable} />
            </>
          )}
          {transferred && (
            <>
              <ListInput label={t("Primary name servers")} value={value("primary_name_servers", o.primary_name_servers)} onChange={(v) => set({ primary_name_servers: v })} disabled={!editable} />
              {zone.kind === "secondary" && (
                <>
                  <Select label={t("Transfer protocol")} data={["tcp", "tls"]} value={value("primary_zone_transfer_protocol", o.primary_zone_transfer_protocol)} onChange={(v) => set({ primary_zone_transfer_protocol: v })} disabled={!editable} />
                  <TextInput label={t("Transfer TSIG key")} value={value("primary_zone_transfer_tsig_key_name", o.primary_zone_transfer_tsig_key_name ?? "") ?? ""} onChange={(e) => set({ primary_zone_transfer_tsig_key_name: e.currentTarget.value || null })} disabled={!editable} />
                  <Switch label={t("Verify the ZONEMD digest after transfers")} checked={value("validate_zone", o.validate_zone)} onChange={(e) => set({ validate_zone: e.currentTarget.checked })} disabled={!editable} />
                </>
              )}
            </>
          )}
          {editable && (
            <Group justify="flex-end">
              <Button disabled={Object.keys(draft).length === 0} loading={save.isPending} onClick={() => save.mutate({ options: draft })}>
                {t("Save options")}
              </Button>
            </Group>
          )}
        </Stack>
      </Card>
    </Stack>
  );
}

/** Adds the zone's own private key in PEM (bring your own key). */
function ImportKeyModal({ zone, onClose, onDone }: { zone: string; onClose: () => void; onDone: (r: Schemas["DnssecResult"]) => void }) {
  const { t } = useTranslation();
  const form = useForm({ initialValues: { type: "zsk", algorithm: "ecdsa:p256", pem: "" } });
  const save = useMutation({
    mutationFn: (v: typeof form.values) => {
      const [algorithm, variant] = v.algorithm.split(":");
      return unwrap(
        api.POST("/zones/{zone}/dnssec/keys/import", {
          params: { path: { zone } },
          body: { type: v.type, algorithm, pem: v.pem, ...(algorithm === "rsa" ? { hash: variant } : { curve: variant }) },
        }),
      );
    },
    onSuccess: (r) => {
      onDone(r);
      onClose();
    },
    onError: showError,
  });
  return (
    <Modal opened onClose={onClose} title={t("Import a private key")} size="lg">
      <form onSubmit={form.onSubmit((v) => save.mutate(v))}>
        <Stack>
          <Group grow>
            <Select label={t("Key type")} data={["ksk", "zsk", "csk"]} allowDeselect={false} {...form.getInputProps("type")} />
            <Select
              label={t("Algorithm")}
              allowDeselect={false}
              data={[
                { value: "ecdsa:p256", label: "ECDSA P-256 (13)" },
                { value: "ecdsa:p384", label: "ECDSA P-384 (14)" },
                { value: "eddsa:ed25519", label: "Ed25519 (15)" },
                { value: "eddsa:ed448", label: "Ed448 (16)" },
                { value: "rsa:sha256", label: "RSA/SHA-256 (8)" },
                { value: "rsa:sha512", label: "RSA/SHA-512 (10)" },
                { value: "rsa:sha1", label: "RSA/SHA-1 (5/7)" },
              ]}
              {...form.getInputProps("algorithm")}
            />
          </Group>
          <Textarea
            label={t("Private key (PEM)")}
            description={t("PKCS#8 (BEGIN PRIVATE KEY), PKCS#1 (BEGIN RSA PRIVATE KEY) or SEC1 (BEGIN EC PRIVATE KEY). It is added as Generated: publish it next.")}
            autosize
            minRows={6}
            styles={{ input: { fontFamily: "monospace" } }}
            required
            {...form.getInputProps("pem")}
          />
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              {t("Cancel")}
            </Button>
            <Button type="submit" loading={save.isPending} disabled={!form.values.pem.trim()}>
              {t("Import")}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function DnssecTab({ zone, editable }: { zone: Zone; editable: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const path = { zone: zone.name };
  const [message, setMessage] = useState<string | null>(null);
  const done = (r: Schemas["DnssecResult"]) => {
    qc.setQueryData<Schemas["ZoneView"]>(["zone", zone.name], (old) => (old ? { ...old, ...r.zone } : old));
    void qc.invalidateQueries({ queryKey: ["records", zone.name] });
    void qc.invalidateQueries({ queryKey: ["zones"] });
    setMessage(r.message);
  };
  const run = useMutation({ mutationFn: (f: () => Promise<Schemas["DnssecResult"]>) => f(), onSuccess: done, onError: showError });
  const [importing, setImporting] = useState(false);
  const [timing, setTiming] = useState<{ tag: number; days: number } | null>(null);
  const [ttl, setTtl] = useState<number | null>(null);
  const signForm = useForm({ initialValues: { algorithm: "ecdsa", curve: "p256", keys: "ksk+zsk", nx_proof: "nsec" } });
  const ds = useQuery({
    queryKey: ["ds", zone.name, zone.keys.length],
    queryFn: () => unwrap(api.GET("/zones/{zone}/dnssec/ds", { params: { path } })),
    enabled: zone.dnssec !== "unsigned",
  });
  if (zone.kind !== "primary") {
    return <Alert>{t("DNSSEC signing is available for primary zones.")}</Alert>;
  }
  const signed = zone.dnssec !== "unsigned";
  return (
    <Stack maw={900}>
      {message && (
        <Alert withCloseButton onClose={() => setMessage(null)}>
          <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>
            {message}
          </Text>
        </Alert>
      )}
      {!signed ? (
        <Card withBorder>
          <Title order={4} mb="sm">
            {t("Sign the zone")}
          </Title>
          <form onSubmit={signForm.onSubmit((v) => run.mutate(() => unwrap(api.POST("/zones/{zone}/dnssec/sign", { params: { path }, body: { ...v, curve: v.algorithm === "rsa" ? null : v.curve } }))))}>
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <Select label={t("Algorithm")} data={[{ value: "ecdsa", label: "ECDSA" }, { value: "eddsa", label: "EdDSA" }, { value: "rsa", label: "RSA" }]} allowDeselect={false} {...signForm.getInputProps("algorithm")} />
              {signForm.values.algorithm !== "rsa" && (
                <Select
                  label={t("Curve")}
                  data={signForm.values.algorithm === "ecdsa" ? ["p256", "p384"] : ["ed25519", "ed448"]}
                  allowDeselect={false}
                  {...signForm.getInputProps("curve")}
                />
              )}
              <Select label={t("Keys")} data={[{ value: "ksk+zsk", label: "KSK + ZSK" }, { value: "csk", label: t("Combined key (CSK)") }]} allowDeselect={false} {...signForm.getInputProps("keys")} />
              <Select label={t("Denial of existence")} data={[{ value: "nsec", label: "NSEC" }, { value: "nsec3", label: "NSEC3" }]} allowDeselect={false} {...signForm.getInputProps("nx_proof")} />
            </SimpleGrid>
            {editable && (
              <Group justify="flex-end" mt="md">
                <Button type="submit" loading={run.isPending}>
                  {t("Sign")}
                </Button>
              </Group>
            )}
          </form>
        </Card>
      ) : (
        <>
          <Card withBorder>
            <Group justify="space-between" mb="sm">
              <Title order={4}>{t("Keys")}</Title>
              <Badge color="teal">{zone.dnssec.toUpperCase()}</Badge>
            </Group>
            {zone.unsigning && <Alert color="orange" mb="sm">{zone.unsigning}</Alert>}
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t("Tag")}</Table.Th>
                  <Table.Th>{t("Type")}</Table.Th>
                  <Table.Th>{t("Algorithm")}</Table.Th>
                  <Table.Th>{t("State")}</Table.Th>
                  <Table.Th>{t("Rollover")}</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {zone.keys.map((k) => (
                  <Table.Tr key={k.tag}>
                    <Table.Td>{k.tag}</Table.Td>
                    <Table.Td>{k.type.toUpperCase()}</Table.Td>
                    <Table.Td>{algorithmLabel(k.algorithm)}</Table.Td>
                    <Table.Td>
                      <Badge variant="light" color={k.state === "active" ? "green" : k.state === "retired" ? "gray" : "blue"}>
                        {k.state}
                      </Badge>
                      {k.retiring && <Text size="xs" c="dimmed">{t("retiring")}</Text>}
                    </Table.Td>
                    <Table.Td>
                      {editable ? (
                        <Anchor component="button" type="button" size="sm" onClick={() => setTiming({ tag: k.tag, days: k.rollover_days })}>
                          {k.rollover_days ? t("every {{n}} days", { n: k.rollover_days }) : t("never")}
                        </Anchor>
                      ) : k.rollover_days ? (
                        t("every {{n}} days", { n: k.rollover_days })
                      ) : (
                        "—"
                      )}
                    </Table.Td>
                    <Table.Td>
                      {editable && (
                        <Group gap={4} justify="flex-end" wrap="nowrap">
                          {k.state === "active" && (
                            <Button size="compact-xs" variant="light" onClick={() => run.mutate(() => unwrap(api.POST("/zones/{zone}/dnssec/keys/{tag}/{action}", { params: { path: { ...path, tag: k.tag, action: "rollover" } } })))}>
                              {t("Roll over")}
                            </Button>
                          )}
                          {k.state === "ready" && k.type !== "zsk" && (
                            <Button size="compact-xs" variant="light" onClick={() => run.mutate(() => unwrap(api.POST("/zones/{zone}/dnssec/keys/{tag}/{action}", { params: { path: { ...path, tag: k.tag, action: "activate" } } })))}>
                              {t("Activate")}
                            </Button>
                          )}
                          {k.state === "generated" && (
                            <Button size="compact-xs" variant="subtle" color="red" onClick={() => run.mutate(() => unwrap(api.DELETE("/zones/{zone}/dnssec/keys/{tag}", { params: { path: { ...path, tag: k.tag } } })))}>
                              {t("Delete")}
                            </Button>
                          )}
                        </Group>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
            <Modal opened={timing != null} onClose={() => setTiming(null)} title={t("Automatic rollover of key {{tag}}", { tag: timing?.tag ?? "" })}>
              <Stack>
                <NumberInput
                  label={t("Roll the key over every (days)")}
                  description={t("0: never. A KSK or CSK successor waits until the parent publishes its DS.")}
                  min={0}
                  max={365}
                  value={timing?.days ?? 0}
                  onChange={(v) => timing && setTiming({ ...timing, days: Number(v) || 0 })}
                />
                <Group justify="flex-end">
                  <Button
                    loading={run.isPending}
                    onClick={() =>
                      timing &&
                      run.mutate(
                        () => unwrap(api.PUT("/zones/{zone}/dnssec/keys/{tag}/rollover-days", { params: { path: { ...path, tag: timing.tag } }, body: { days: timing.days } })),
                        { onSuccess: () => setTiming(null) },
                      )
                    }
                  >
                    {t("Save")}
                  </Button>
                </Group>
              </Stack>
            </Modal>
            <Group mt="md" align="flex-end">
              <NumberInput
                label={t("DNSKEY TTL (seconds)")}
                w={200}
                size="xs"
                min={0}
                disabled={!editable}
                value={ttl ?? zone.dnskey_ttl ?? 3600}
                onChange={(v) => setTtl(v === "" ? null : Number(v))}
              />
              {editable && ttl != null && ttl !== zone.dnskey_ttl && (
                <Button size="xs" variant="light" loading={run.isPending} onClick={() => run.mutate(() => unwrap(api.PUT("/zones/{zone}/dnssec/dnskey-ttl", { params: { path }, body: { ttl } })), { onSuccess: () => setTtl(null) })}>
                  {t("Change the TTL")}
                </Button>
              )}
            </Group>
            {editable && (
              <Group mt="md">
                <Button size="xs" variant="default" onClick={() => run.mutate(() => unwrap(api.POST("/zones/{zone}/dnssec/keys", { params: { path }, body: { type: "zsk" } })))}>
                  {t("Generate a ZSK")}
                </Button>
                <Button size="xs" variant="default" onClick={() => setImporting(true)}>
                  {t("Import a key")}
                </Button>
                {importing && <ImportKeyModal zone={zone.name} onClose={() => setImporting(false)} onDone={done} />}
                {zone.keys.some((k) => k.state === "generated") && (
                  <Button size="xs" variant="default" onClick={() => run.mutate(() => unwrap(api.POST("/zones/{zone}/dnssec/keys/publish", { params: { path } })))}>
                    {t("Publish generated keys")}
                  </Button>
                )}
                <Button
                  size="xs"
                  variant="default"
                  onClick={() => run.mutate(() => unwrap(api.PUT("/zones/{zone}/dnssec/nx-proof", { params: { path }, body: { nx_proof: zone.dnssec === "nsec" ? "nsec3" : "nsec" } })))}
                >
                  {zone.dnssec === "nsec" ? t("Switch to NSEC3") : t("Switch to NSEC")}
                </Button>
                {zone.unsigning ? (
                  <Button size="xs" variant="light" onClick={() => run.mutate(() => unwrap(api.POST("/zones/{zone}/dnssec/cancel-unsign", { params: { path } })))}>
                    {t("Cancel unsigning")}
                  </Button>
                ) : (
                  <Button size="xs" variant="light" color="red" onClick={() => run.mutate(() => unwrap(api.POST("/zones/{zone}/dnssec/unsign", { params: { path }, body: {} })))}>
                    {t("Unsign safely")}
                  </Button>
                )}
              </Group>
            )}
          </Card>
          <Card withBorder>
            <Title order={4} mb="xs">
              {t("DS records for the parent zone")}
            </Title>
            <Code block>{(ds.data?.records ?? []).join("\n") || "—"}</Code>
          </Card>
        </>
      )}
    </Stack>
  );
}

function ZoneFileTab({ zone, editable }: { zone: Zone; editable: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [text, setText] = useState("");
  const [overwrite, setOverwrite] = useState(false);
  const [replaceZone, setReplaceZone] = useState(false);
  const [keepSerial, setKeepSerial] = useState(false);
  const download = async () => {
    try {
      const r = await apiFetch(`/zones/${encodeURIComponent(zone.name)}/export`);
      saveBlob(await r.blob(), `${zone.name}zone`);
    } catch (e) {
      showError(e);
    }
  };
  const imp = useMutation({
    mutationFn: () => unwrap(api.POST("/zones/{zone}/import", { params: { path: { zone: zone.name } }, body: { zone_file: text, overwrite, replace_zone: replaceZone, keep_serial: keepSerial } })),
    onSuccess: (z) => {
      qc.setQueryData<Schemas["ZoneView"]>(["zone", zone.name], (old) => (old ? { ...old, ...z } : old));
      void qc.invalidateQueries({ queryKey: ["records", zone.name] });
      setText("");
      showSaved(t("Records imported"));
    },
    onError: showError,
  });
  return (
    <Stack maw={900}>
      <Group>
        <Button leftSection={<IconDownload size={16} />} variant="default" onClick={download}>
          {t("Download the zone file")}
        </Button>
      </Group>
      {editable && zone.kind === "primary" && (
        <Card withBorder>
          <Title order={4} mb="xs">
            {t("Import records")}
          </Title>
          <Textarea autosize minRows={6} maxRows={20} styles={{ input: { fontFamily: "monospace" } }} placeholder={"www 300 A 192.0.2.1\nmail 300 MX 10 mx.example.com."} value={text} onChange={(e) => setText(e.currentTarget.value)} />
          <Group justify="space-between" mt="sm" align="flex-end">
            <Stack gap={4}>
              <Switch label={t("Replace the record sets in the file")} checked={overwrite || replaceZone} disabled={replaceZone} onChange={(e) => setOverwrite(e.currentTarget.checked)} />
              <Switch label={t("Replace the whole zone")} checked={replaceZone} onChange={(e) => setReplaceZone(e.currentTarget.checked)} />
              <Switch label={t("Keep the file's SOA serial")} checked={keepSerial} onChange={(e) => setKeepSerial(e.currentTarget.checked)} />
            </Stack>
            <Button disabled={!text.trim()} loading={imp.isPending} onClick={() => imp.mutate()}>
              {t("Import")}
            </Button>
          </Group>
        </Card>
      )}
    </Stack>
  );
}

/** Converts the zone to another kind (secondary taken over as primary, and so on). */
function ConvertModal({ zone, opened, onClose }: { zone: Schemas["ZoneView"]; opened: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [kind, setKind] = useState<string | null>(zone.conversions[0] ?? null);
  const convert = useMutation({
    mutationFn: () =>
      unwrap(api.POST("/zones/{zone}/convert", { params: { path: { zone: zone.name } }, body: { kind: kind as Schemas["Kind"] } })),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["zones"] });
      void qc.invalidateQueries({ queryKey: ["zone"] });
      void qc.invalidateQueries({ queryKey: ["records"] });
      const others = r.converted.length - 1;
      showSaved(
        others > 0
          ? t("Converted, with {{n}} member zones", { n: others })
          : t("Converted to a {{kind}} zone", { kind: t(kindLabel(r.converted[0]?.kind ?? "")).toLowerCase() }),
      );
      if (r.unsigned.length > 0) {
        showError(new Error(t("Unsigned now (sign them again): {{zones}}", { zones: r.unsigned.join(", ") })));
      }
      onClose();
    },
    onError: showError,
  });
  const notes: { [kind: string]: string } = {
    primary: t("The zone keeps its records and answers as the primary. A transferred zone's DNSSEC records are removed; sign it again if it was signed. Forwarding records (FWD) are removed."),
    forwarder: t("The zone's SOA and name servers are removed and its records answer as a conditional forwarder zone. A transferred zone's DNSSEC records are removed."),
    catalog: t("The catalog becomes one hosted here. Its members that were primary zones on the old primary become primary zones here; secondary forwarder members become forwarder zones."),
  };
  return (
    <Modal opened={opened} onClose={onClose} title={t("Convert {{zone}}", { zone: zone.name })}>
      <Stack>
        <Select
          label={t("New kind")}
          data={zone.conversions.map((k) => ({ value: k, label: t(kindLabel(k)) }))}
          value={kind}
          onChange={setKind}
          allowDeselect={false}
        />
        {kind && <Text size="sm">{notes[kind]}</Text>}
        <Text size="sm" c="dimmed">
          {t("Options you changed carry over where the new kind uses them; the rest take the new kind's defaults.")}
        </Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t("Cancel")}
          </Button>
          <Button color="orange" disabled={!kind} loading={convert.isPending} onClick={() => convert.mutate()}>
            {t("Convert")}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function CloneModal({ zone, onClose }: { zone: string; onClose: () => void }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const clone = useMutation({
    mutationFn: () => unwrap(api.POST("/zones/{zone}/clone", { params: { path: { zone } }, body: { name: name.trim() } })),
    onSuccess: (z) => {
      void qc.invalidateQueries({ queryKey: ["zones"] });
      showSaved(t("Cloned to {{name}}", { name: z.name }));
      onClose();
      void navigate(`/zones/${encodeURIComponent(z.name)}`);
    },
    onError: showError,
  });
  return (
    <Modal opened onClose={onClose} title={t("Clone {{zone}}", { zone })}>
      <Stack>
        <Text size="sm" c="dimmed">
          {t("Copies the records and options to a new zone. DNSSEC is not copied; record data naming this zone stays as it is.")}
        </Text>
        <TextInput label={t("New zone name")} placeholder="example.net" value={name} onChange={(e) => setName(e.currentTarget.value)} data-autofocus />
        <Group justify="flex-end">
          <Button disabled={!name.trim()} loading={clone.isPending} onClick={() => clone.mutate()}>
            {t("Clone")}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function ZonePage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const name = decodeURIComponent(useParams().zone ?? "");
  const zone = useZone(name);
  const remove = useMutation({
    mutationFn: () => unwrap(api.DELETE("/zones/{zone}", { params: { path: { zone: name } } })),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["zones"] });
      navigate("/zones");
    },
    onError: showError,
  });
  const refresh = useMutation({
    mutationFn: (resync: boolean) => unwrap(api.POST("/zones/{zone}/refresh", { params: { path: { zone: name } }, body: { resync } })),
    onSuccess: () => showSaved(t("Refresh started")),
    onError: showError,
  });
  const [converting, convertModal] = useDisclosure(false);
  const [cloning, cloneModal] = useDisclosure(false);
  const z = zone.data;
  if (!z) return zone.isError ? <Alert color="red">{String(zone.error)}</Alert> : null;
  const fromFile = z.source === "file";
  const editable = !fromFile && z.my_access.includes("modify");
  const recordsEditable = editable && (z.kind === "primary" || z.kind === "forwarder");
  return (
    <>
      <PageHeader
        title={z.name}
        description={
          <>
            {t(kindLabel(z.kind))} · {t("serial")} {z.serial} · {t("{{n}} records", { n: z.records })}
            {fromFile && ` · ${t("from a zone file in the configuration (read-only)")}`}
            {z.refresh && ` · ${z.refresh.failed ? t("last refresh failed") : t("refreshed")}`}
            {z.refresh?.expires_in != null && ` · ${z.refresh.expires_in < 0 ? t("expired") : t("expires in {{time}} unless refreshed", { time: durationLabel(z.refresh.expires_in * 1000, t) })}`}
          </>
        }
        actions={
          <>
            {z.refresh && editable && (
              <Tooltip label={t("Check the primary now")}>
                <Button variant="default" leftSection={<IconRefresh size={16} />} onClick={() => refresh.mutate(false)}>
                  {t("Refresh")}
                </Button>
              </Tooltip>
            )}
            {!fromFile && z.my_access.includes("delete") && z.conversions.length > 0 && (
              <Button variant="default" leftSection={<IconArrowsExchange size={16} />} onClick={convertModal.open}>
                {t("Convert")}
              </Button>
            )}
            {(z.kind === "primary" || z.kind === "forwarder") && can("zones", "modify") && (
              <Button variant="default" leftSection={<IconCopy size={16} />} onClick={cloneModal.open}>
                {t("Clone")}
              </Button>
            )}
            {can("administration") && (
              <Button
                variant="default"
                leftSection={<IconHistory size={16} />}
                component={Link}
                to={`/admin/audit?target=${encodeURIComponent(z.name.replace(/\.$/, ""))}&action=zones.`}
              >
                {t("History")}
              </Button>
            )}
            {!fromFile && z.my_access.includes("delete") && (
              <Button variant="subtle" color="red" onClick={() => confirmDelete(z.name, () => remove.mutate())}>
                {t("Delete zone")}
              </Button>
            )}
          </>
        }
      />
      {converting && <ConvertModal zone={z} opened={converting} onClose={convertModal.close} />}
      {cloning && <CloneModal zone={z.name} onClose={cloneModal.close} />}
      <Tabs defaultValue="records" keepMounted={false}>
        <Tabs.List mb="md">
          <Tabs.Tab value="records">{t("Records")}</Tabs.Tab>
          <Tabs.Tab value="options">{t("Options")}</Tabs.Tab>
          <Tabs.Tab value="dnssec">DNSSEC</Tabs.Tab>
          <Tabs.Tab value="file">{t("Zone file")}</Tabs.Tab>
          {can("administration") && <Tabs.Tab value="access">{t("Access")}</Tabs.Tab>}
        </Tabs.List>
        <Tabs.Panel value="records">
          <RecordsTab zone={z.name} editable={recordsEditable} canDelete={recordsEditable && z.my_access.includes("delete")} />
        </Tabs.Panel>
        <Tabs.Panel value="options">
          <OptionsTab zone={z} editable={editable} />
        </Tabs.Panel>
        <Tabs.Panel value="dnssec">
          <DnssecTab zone={z} editable={editable} />
        </Tabs.Panel>
        <Tabs.Panel value="file">
          <ZoneFileTab zone={z} editable={editable} />
        </Tabs.Panel>
        {can("administration") && (
          <Tabs.Panel value="access">
            <ZoneAccessTab zone={z.name} editable={can("administration", "modify")} />
          </Tabs.Panel>
        )}
      </Tabs>
    </>
  );
}
