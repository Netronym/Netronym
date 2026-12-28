// DHCP: the on/off switch, scopes (an editor for the common fields plus JSON for the rest) and
// leases (remove, reserve).
import { ActionIcon, Alert, Badge, Button, Card, Code, Drawer, Group, JsonInput, NumberInput, SimpleGrid, Stack, Switch, Table, Text, Textarea, TextInput, Title, Tooltip } from "@mantine/core";
import { IconLock, IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { notifications } from "@mantine/notifications";
import { api, unwrap, type Schemas } from "../api/client";
import { useAuth } from "../auth";
import { PageHeader } from "../components/PageHeader";
import { confirmDelete, showError, showSaved } from "../components/util";
import { ListInput } from "../components/ListInput";

type Scope = Schemas["ScopeConfig"];
type Reservation = Schemas["Reservation"];

const EDITED = ["name", "range", "subnet_mask", "lease_hours", "router", "dns_servers", "domain_name", "domain_search", "exclusions", "reservations", "rapid_commit"] as const;

const NEW_SCOPE: Scope = { name: "", range: ["", ""], subnet_mask: "255.255.255.0" };

/** The scope's fields the form does not cover, as JSON. */
function advancedOf(s: Scope): string {
  const rest: Record<string, unknown> = { ...s };
  for (const k of EDITED) delete rest[k];
  return JSON.stringify(rest, null, 2);
}

function exclusionsText(x: string[][] | undefined) {
  return (x ?? []).map((e) => `${e[0]} - ${e[1]}`).join("\n");
}

function parseExclusions(t: string): string[][] {
  return t
    .split("\n")
    .map((l) => l.split(/[\s-]+/).filter(Boolean))
    .filter((p) => p.length > 0)
    .map((p) => [p[0], p[1] ?? p[0]]);
}

function ScopeEditor({ initial, onClose }: { initial: Scope | null; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [s, setS] = useState<Scope>(initial ?? NEW_SCOPE);
  const [exclusions, setExclusions] = useState(exclusionsText(s.exclusions));
  const [advanced, setAdvanced] = useState(advancedOf(s));
  const set = (patch: Partial<Scope>) => setS({ ...s, ...patch });
  const reservations: Reservation[] = s.reservations ?? [];
  const setReservation = (i: number, patch: Partial<Reservation>) => set({ reservations: reservations.map((r, j) => (j === i ? { ...r, ...patch } : r)) });
  const save = useMutation({
    mutationFn: () => {
      let extra: Record<string, unknown> = {};
      try {
        extra = advanced.trim() ? JSON.parse(advanced) : {};
      } catch {
        throw new Error(t("The advanced settings are not valid JSON"));
      }
      const body: Scope = { ...extra, ...s, exclusions: parseExclusions(exclusions) } as Scope;
      if (!body.lease_hours) delete body.lease_hours;
      if (!body.router) delete body.router;
      if (!body.domain_name) delete body.domain_name;
      return unwrap(api.PUT("/dhcp/scopes/{name}", { params: { path: { name: initial?.name ?? s.name } }, body }));
    },
    onSuccess: (data) => {
      qc.setQueryData(["dhcp"], data);
      showSaved();
      onClose();
    },
    onError: showError,
  });
  return (
    <Stack>
      <TextInput label={t("Name")} required value={s.name} onChange={(e) => set({ name: e.currentTarget.value })} />
      <SimpleGrid cols={3}>
        <TextInput label={t("First address")} required placeholder="192.168.1.100" value={s.range[0]} onChange={(e) => set({ range: [e.currentTarget.value, s.range[1]] })} />
        <TextInput label={t("Last address")} required placeholder="192.168.1.199" value={s.range[1]} onChange={(e) => set({ range: [s.range[0], e.currentTarget.value] })} />
        <TextInput label={t("Subnet mask")} required value={s.subnet_mask} onChange={(e) => set({ subnet_mask: e.currentTarget.value })} />
      </SimpleGrid>
      <SimpleGrid cols={2}>
        <NumberInput label={t("Lease time (hours)")} placeholder="24" min={1} value={s.lease_hours ?? ""} onChange={(v) => set({ lease_hours: v === "" ? undefined : Number(v) })} />
        <TextInput label={t("Router")} placeholder="192.168.1.1" value={s.router ?? ""} onChange={(e) => set({ router: e.currentTarget.value || null })} />
      </SimpleGrid>
      <ListInput
        label={t("DNS servers")}
        description={t("Empty: this server")}
        value={s.dns_servers ?? []}
        onChange={(v) => set({ dns_servers: v.length ? v : null })}
      />
      <SimpleGrid cols={2}>
        <TextInput label={t("Domain name")} description={t("Clients are registered in DNS as <host>.<domain>")} placeholder="home.arpa" value={s.domain_name ?? ""} onChange={(e) => set({ domain_name: e.currentTarget.value || null })} />
        <ListInput label={t("Domain search list")} value={s.domain_search ?? []} onChange={(v) => set({ domain_search: v })} />
      </SimpleGrid>
      <Textarea label={t("Excluded addresses")} description={t("One range per line: first - last")} autosize minRows={2} styles={{ input: { fontFamily: "monospace" } }} value={exclusions} onChange={(e) => setExclusions(e.currentTarget.value)} />
      <div>
        <Group justify="space-between" mb={4}>
          <Text size="sm" fw={500}>
            {t("Reservations")}
          </Text>
          <Button size="compact-xs" variant="light" onClick={() => set({ reservations: [...reservations, { mac: "", address: "" }] })}>
            {t("Add a reservation")}
          </Button>
        </Group>
        {reservations.map((r, i) => (
          <Group key={i} gap="xs" mb={4} wrap="nowrap">
            <TextInput aria-label={t("MAC address")} placeholder="aa:bb:cc:dd:ee:ff" value={r.mac} onChange={(e) => setReservation(i, { mac: e.currentTarget.value })} style={{ flex: 1 }} />
            <TextInput aria-label={t("Address")} placeholder="192.168.1.10" value={r.address} onChange={(e) => setReservation(i, { address: e.currentTarget.value })} style={{ flex: 1 }} />
            <TextInput aria-label={t("Host name")} placeholder={t("Host name")} value={r.host_name ?? ""} onChange={(e) => setReservation(i, { host_name: e.currentTarget.value || null })} style={{ flex: 1 }} />
            <NumberInput aria-label={t("Lease hours")} placeholder={t("Lease h")} min={1} w={90} value={r.lease_hours ?? ""} onChange={(v) => setReservation(i, { lease_hours: v === "" ? null : Number(v) })} />
            <ActionIcon variant="subtle" color="red" aria-label={t("Remove")} onClick={() => set({ reservations: reservations.filter((_, j) => j !== i) })}>
              <IconTrash size={16} />
            </ActionIcon>
          </Group>
        ))}
      </div>
      <Switch
        label={t("Rapid commit (RFC 4039)")}
        description={t("Clients that ask get their address in two messages instead of four; no ping check first")}
        checked={s.rapid_commit ?? false}
        onChange={(e) => set({ rapid_commit: e.currentTarget.checked })}
      />
      <JsonInput
        label={t("Advanced settings (JSON)")}
        description={t("Other scope settings: static_routes, ntp_servers, wins_servers, options, vendor_info, ping_check, offer_delay_ms, allow_only_reserved, ...")}
        autosize
        minRows={3}
        formatOnBlur
        validationError={t("Invalid JSON")}
        value={advanced}
        onChange={setAdvanced}
      />
      <Group justify="flex-end">
        <Button variant="default" onClick={onClose}>
          {t("Cancel")}
        </Button>
        <Button loading={save.isPending} disabled={!s.name.trim()} onClick={() => save.mutate()}>
          {t("Save")}
        </Button>
      </Group>
    </Stack>
  );
}

/** Looks for other DHCP servers on the scope's network. */
function ProbeButton({ scope }: { scope: string }) {
  const { t } = useTranslation();
  const probe = useMutation({
    mutationFn: () => unwrap(api.POST("/dhcp/scopes/{name}/probe", { params: { path: { name: scope } } })),
    onSuccess: (r) => {
      const list = r.servers as { server: string; offered: string }[];
      if (list.length === 0) {
        showSaved(t("No other DHCP server answered on {{scope}}", { scope }));
      } else {
        notifications.show({
          color: "orange",
          autoClose: false,
          title: t("Another DHCP server answers on {{scope}}", { scope }),
          message: list.map((a) => t("{{server}} offered {{address}}", { server: a.server, address: a.offered })).join("\n"),
        });
      }
    },
    onError: showError,
  });
  return (
    <Tooltip label={t("Look for other DHCP servers on this network (6 seconds)")}>
      <Button size="compact-xs" variant="subtle" loading={probe.isPending} onClick={() => probe.mutate()}>
        {t("Check for other servers")}
      </Button>
    </Tooltip>
  );
}

export function DhcpPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ["dhcp"], queryFn: () => unwrap(api.GET("/dhcp")) });
  const leases = useQuery({ queryKey: ["dhcp-leases"], queryFn: () => unwrap(api.GET("/dhcp/leases")), refetchInterval: 15_000 });
  const [editing, setEditing] = useState<Scope | null | undefined>(undefined);
  const modify = can("dhcp", "modify");
  const refresh = (data?: Schemas["DhcpStatus"]) => {
    if (data) qc.setQueryData(["dhcp"], data);
    void qc.invalidateQueries({ queryKey: ["dhcp-leases"] });
  };
  const enable = useMutation({
    mutationFn: (enabled: boolean) => unwrap(api.PUT("/dhcp", { body: { enabled } })),
    onSuccess: refresh,
    onError: showError,
  });
  const removeScope = useMutation({
    mutationFn: (name: string) => unwrap(api.DELETE("/dhcp/scopes/{name}", { params: { path: { name } } })),
    onSuccess: refresh,
    onError: showError,
  });
  const removeLease = useMutation({
    mutationFn: (l: Schemas["ScopeLease"]) => unwrap(api.DELETE("/dhcp/leases/{scope}/{client_id}", { params: { path: { scope: l.scope, client_id: l.client_id } } })),
    onSuccess: () => refresh(),
    onError: showError,
  });
  const reserve = useMutation({
    mutationFn: (l: Schemas["ScopeLease"]) => unwrap(api.POST("/dhcp/leases/{scope}/{client_id}/reserve", { params: { path: { scope: l.scope, client_id: l.client_id } } })),
    onSuccess: (data) => {
      refresh(data);
      showSaved(t("Reserved"));
    },
    onError: showError,
  });
  const restart = useMutation({ mutationFn: () => unwrap(api.POST("/server/restart")), onError: showError });
  const s = status.data;
  return (
    <>
      <PageHeader
        title={t("DHCP")}
        description={t("Hands out addresses on your networks and registers clients' names in DNS.")}
        actions={modify && <Button onClick={() => setEditing(null)}>{t("Add a scope")}</Button>}
      />
      {s && (
        <Card withBorder mb="md">
          <Group justify="space-between">
            <Switch label={t("Serve DHCP")} checked={s.enabled} disabled={!modify} onChange={(e) => enable.mutate(e.currentTarget.checked)} />
            <Badge color={s.running ? "green" : "gray"} variant="light">
              {s.running ? t("Running") : t("Not running")}
            </Badge>
          </Group>
          {s.enabled !== s.running && (
            <Alert color="orange" mt="sm">
              <Group justify="space-between">
                <Text size="sm">{t("Turning DHCP on or off applies after a restart. Port 67 needs root or CAP_NET_BIND_SERVICE.")}</Text>
                {can("administration", "modify") && (
                  <Button size="xs" color="orange" loading={restart.isPending} onClick={() => restart.mutate()}>
                    {t("Restart now")}
                  </Button>
                )}
              </Group>
            </Alert>
          )}
        </Card>
      )}
      <Title order={4} mb="xs">
        {t("Scopes")}
      </Title>
      <Card withBorder padding={0} mb="lg">
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Name")}</Table.Th>
              <Table.Th>{t("Range")}</Table.Th>
              <Table.Th>{t("Interface")}</Table.Th>
              <Table.Th>{t("Domain")}</Table.Th>
              <Table.Th>{t("Leases")}</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {(s?.scopes ?? []).map((c) => (
              <Table.Tr key={c.name}>
                <Table.Td>
                  {c.name} {c.enabled === false && <Badge size="xs" color="gray">{t("off")}</Badge>}
                </Table.Td>
                <Table.Td>
                  <Code>
                    {c.range[0]} – {c.range[1]}
                  </Code>{" "}
                  / {c.subnet_mask}
                </Table.Td>
                <Table.Td>
                  {(() => {
                    const i = s?.interfaces.find((x) => x.scope === c.name);
                    return i?.interface ? (
                      <>
                        <Code>{i.interface}</Code>{" "}
                        <Text span size="xs" c="dimmed">
                          {i.address}
                        </Text>
                      </>
                    ) : (
                      <Tooltip label={t("No interface of this host is in this network, so the scope can't be served here.")} multiline w={260}>
                        <Badge size="sm" color="orange" variant="light">
                          {t("none")}
                        </Badge>
                      </Tooltip>
                    );
                  })()}
                </Table.Td>
                <Table.Td>{c.domain_name ?? "—"}</Table.Td>
                <Table.Td>{s?.lease_counts[c.name] ?? 0}</Table.Td>
                <Table.Td>
                  <Group gap={4} justify="flex-end">
                    {can("dhcp", "modify") && s?.enabled && <ProbeButton scope={c.name} />}
                    <Button size="compact-xs" variant="light" onClick={() => setEditing(c)}>
                      {t("Edit")}
                    </Button>
                    {can("dhcp", "delete") && (
                      <Button size="compact-xs" variant="subtle" color="red" onClick={() => confirmDelete(c.name, () => removeScope.mutate(c.name))}>
                        {t("Delete")}
                      </Button>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        {s && s.scopes.length === 0 && (
          <Text c="dimmed" ta="center" p="md">
            {t("No scopes yet.")}
          </Text>
        )}
      </Card>
      <Title order={4} mb="xs">
        {t("Leases")}
      </Title>
      <Card withBorder padding={0}>
        <Table striped>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Address")}</Table.Th>
              <Table.Th>{t("Host name")}</Table.Th>
              <Table.Th>{t("MAC address")}</Table.Th>
              <Table.Th>{t("Scope")}</Table.Th>
              <Table.Th>{t("Expires")}</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {(leases.data ?? []).map((l) => (
              <Table.Tr key={`${l.scope}/${l.client_id}`} data-testid="dhcp-lease">
                <Table.Td>
                  {l.address} {l.reserved && <Badge size="xs" variant="light">{t("reserved")}</Badge>}
                </Table.Td>
                <Table.Td>{l.host_name ?? "—"}</Table.Td>
                <Table.Td>
                  <Code>{l.hardware_address}</Code>
                </Table.Td>
                <Table.Td>{l.scope}</Table.Td>
                <Table.Td>{new Date(l.expires * 1000).toLocaleString()}</Table.Td>
                <Table.Td>
                  <Group gap={4} justify="flex-end" wrap="nowrap">
                    {modify && !l.reserved && (
                      <Tooltip label={t("Reserve this address for the client")}>
                        <ActionIcon variant="subtle" aria-label={t("Reserve")} onClick={() => reserve.mutate(l)}>
                          <IconLock size={16} />
                        </ActionIcon>
                      </Tooltip>
                    )}
                    {can("dhcp", "delete") && (
                      <ActionIcon variant="subtle" color="red" aria-label={t("Remove lease")} onClick={() => confirmDelete(l.address, () => removeLease.mutate(l))}>
                        <IconTrash size={16} />
                      </ActionIcon>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        {(leases.data ?? []).length === 0 && (
          <Text c="dimmed" ta="center" p="md">
            {t("No leases.")}
          </Text>
        )}
      </Card>
      <Drawer opened={editing !== undefined} onClose={() => setEditing(undefined)} position="right" size="xl" title={editing ? t("Edit scope {{name}}", { name: editing.name }) : t("Add a scope")}>
        {editing !== undefined && <ScopeEditor key={editing?.name ?? "new"} initial={editing} onClose={() => setEditing(undefined)} />}
      </Drawer>
    </>
  );
}
