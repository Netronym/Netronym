// Clustering: create a cluster with this node as its primary or join one as a secondary, see
// the nodes, remove secondaries, leave or delete the cluster.
import { Alert, Badge, Button, Card, Checkbox, Code, Group, NumberInput, PasswordInput, Stack, Table, Tabs, Text, TextInput, Title } from "@mantine/core";
import { modals } from "@mantine/modals";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { confirmDelete, showError, showSaved } from "../../components/util";
import { ListInput } from "../../components/ListInput";

type Status = Schemas["ClusterStatus"];

function CreateForm({ onCreated }: { onCreated: (s: Status) => void }) {
  const { t } = useTranslation();
  const [domain, setDomain] = useState("");
  const [nodeName, setNodeName] = useState("");
  const [url, setUrl] = useState("");
  const [addresses, setAddresses] = useState<string[]>([]);
  const create = useMutation({
    mutationFn: () =>
      unwrap(
        api.POST("/cluster", {
          body: { domain: domain.trim(), url: url.trim(), addresses, node_name: nodeName.trim() || null },
        }),
      ),
    onSuccess: (s) => {
      showSaved(t("Cluster created"));
      onCreated(s);
    },
    onError: showError,
  });
  const fullName = domain.trim() ? `${nodeName.trim() || "…"}.${domain.trim()}` : "";
  return (
    <Card withBorder maw={720}>
      <Stack>
        <Title order={4}>{t("Create a cluster")}</Title>
        <Text size="sm" c="dimmed">
          {t("This node becomes the primary. Every primary and forwarder zone joins the cluster catalog zone, and zones created later join it too; secondaries joining the cluster get copies of them.")}
        </Text>
        <TextInput label={t("Cluster domain")} required placeholder="cluster.example" description={t("A zone naming the nodes is created for it")} value={domain} onChange={(e) => setDomain(e.currentTarget.value)} />
        <TextInput label={t("Node name")} placeholder={t("The first label of the server domain")} description={fullName && t("This node will be {{name}}", { name: fullName })} value={nodeName} onChange={(e) => setNodeName(e.currentTarget.value)} />
        <TextInput label={t("Web service URL")} required placeholder="https://ns1.cluster.example:8453/" description={t("HTTPS, as the other nodes reach this node")} value={url} onChange={(e) => setUrl(e.currentTarget.value)} />
        <ListInput label={t("Addresses")} required placeholder="192.0.2.1" description={t("The addresses the other nodes reach this node on for zone transfers and NOTIFY")} value={addresses} onChange={setAddresses} />
        <Group>
          <Button loading={create.isPending} disabled={!domain.trim() || !url.trim() || addresses.length === 0} onClick={() => create.mutate()}>
            {t("Create cluster")}
          </Button>
        </Group>
      </Stack>
    </Card>
  );
}

function JoinForm({ onJoined }: { onJoined: (s: Status) => void }) {
  const { t } = useTranslation();
  const [primaryUrl, setPrimaryUrl] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [nodeName, setNodeName] = useState("");
  const [url, setUrl] = useState("");
  const [addresses, setAddresses] = useState<string[]>([]);
  const join = useMutation({
    mutationFn: () =>
      unwrap(
        api.POST("/cluster/join", {
          body: {
            primary_url: primaryUrl.trim(),
            primary_certificate_sha256: fingerprint.trim() || null,
            username: username.trim(),
            password,
            totp: totp.trim() || null,
            url: url.trim(),
            addresses,
            node_name: nodeName.trim() || null,
          },
        }),
      ),
    onSuccess: (s) => {
      showSaved(t("Joined the cluster"));
      onJoined(s);
    },
    onError: showError,
  });
  const ready = primaryUrl.trim() && username.trim() && password && url.trim() && addresses.length > 0;
  return (
    <Card withBorder maw={720}>
      <Stack>
        <Title order={4}>{t("Join a cluster")}</Title>
        <Text size="sm" c="dimmed">
          {t("This node becomes a secondary: it gets every zone of the cluster from the primary. Zones of this node that are not in the cluster stay as they are.")}
        </Text>
        <TextInput label={t("Primary's web service URL")} required placeholder="https://ns1.cluster.example:8453/" value={primaryUrl} onChange={(e) => setPrimaryUrl(e.currentTarget.value)} />
        <TextInput
          label={t("Primary's certificate fingerprint")}
          placeholder="SHA-256"
          description={t("Optional: without it, the certificate the primary presents now is trusted and pinned")}
          value={fingerprint}
          onChange={(e) => setFingerprint(e.currentTarget.value)}
        />
        <Group grow align="flex-start">
          <TextInput label={t("Administrator on the primary")} required autoComplete="off" value={username} onChange={(e) => setUsername(e.currentTarget.value)} />
          <PasswordInput label={t("Password")} required autoComplete="off" value={password} onChange={(e) => setPassword(e.currentTarget.value)} />
          <TextInput label={t("One-time code")} placeholder={t("If two-factor is on")} autoComplete="off" value={totp} onChange={(e) => setTotp(e.currentTarget.value)} />
        </Group>
        <TextInput label={t("Node name")} placeholder={t("The first label of the server domain")} value={nodeName} onChange={(e) => setNodeName(e.currentTarget.value)} />
        <TextInput label={t("Web service URL")} required placeholder="https://ns2.cluster.example:8453/" description={t("HTTPS, as the other nodes reach this node")} value={url} onChange={(e) => setUrl(e.currentTarget.value)} />
        <ListInput label={t("Addresses")} required placeholder="192.0.2.2" description={t("The addresses the other nodes reach this node on for zone transfers and NOTIFY")} value={addresses} onChange={setAddresses} />
        <Group>
          <Button loading={join.isPending} disabled={!ready} onClick={() => join.mutate()}>
            {t("Join cluster")}
          </Button>
        </Group>
      </Stack>
    </Card>
  );
}

/** This node's URL and addresses, and (on the primary) the heartbeat interval. */
function NodeSettings({ status }: { status: Status }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const self = status.nodes.find((n) => n.is_self);
  const [url, setUrl] = useState(self?.url ?? "");
  const [addresses, setAddresses] = useState<string[]>(self?.addresses ?? []);
  const [heartbeat, setHeartbeat] = useState<number | string>(status.heartbeat_interval_secs ?? 30);
  const primary = status.role === "primary";
  const save = useMutation({
    mutationFn: () =>
      unwrap(
        api.PATCH("/cluster", {
          body: {
            url: url.trim() !== self?.url ? url.trim() : null,
            addresses: addresses.join() !== (self?.addresses ?? []).join() ? addresses : null,
            heartbeat_interval_secs: primary && Number(heartbeat) !== status.heartbeat_interval_secs ? Number(heartbeat) : null,
          },
        }),
      ),
    onSuccess: (r) => {
      qc.setQueryData(["cluster"], r);
      showSaved();
    },
    onError: showError,
  });
  return (
    <Card withBorder maw={720}>
      <Title order={5} mb="sm">
        {t("This node's settings")}
      </Title>
      <Stack>
        <TextInput label={t("Web service URL")} description={t("How the other nodes reach this node")} value={url} onChange={(e) => setUrl(e.currentTarget.value)} />
        <ListInput label={t("Addresses")} description={t("For zone transfers and NOTIFY between the nodes")} value={addresses} onChange={setAddresses} />
        {primary && (
          <NumberInput
            label={t("Heartbeat interval (seconds)")}
            description={t("How often secondaries contact the primary and pick up changes")}
            min={5}
            max={3600}
            value={heartbeat}
            onChange={setHeartbeat}
          />
        )}
        <Group>
          <Button loading={save.isPending} onClick={() => save.mutate()}>
            {t("Save")}
          </Button>
        </Group>
      </Stack>
    </Card>
  );
}

export function ClusterPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const modify = can("administration", "modify");
  const status = useQuery({ queryKey: ["cluster"], queryFn: () => unwrap(api.GET("/cluster")) });
  const remove = useMutation({
    mutationFn: (force: boolean) => unwrap(api.DELETE("/cluster", { params: { query: { force } } })),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["cluster"] });
      qc.invalidateQueries({ queryKey: ["zones"] });
      showSaved(t("Cluster deleted"));
    },
    onError: showError,
  });
  const leave = useMutation({
    mutationFn: (force: boolean) => unwrap(api.POST("/cluster/leave", { params: { query: { force } } })),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["cluster"] });
      qc.invalidateQueries({ queryKey: ["zones"] });
      showSaved(t("Left the cluster"));
    },
    onError: showError,
  });
  const removeNode = useMutation({
    mutationFn: (id: number) => unwrap(api.DELETE("/cluster/nodes/{id}", { params: { path: { id } } })),
    onSuccess: (data) => qc.setQueryData(["cluster"], data),
    onError: showError,
  });
  const sync = useMutation({
    mutationFn: () => unwrap(api.POST("/cluster/sync")),
    onSuccess: (r) => {
      qc.invalidateQueries();
      showSaved(r.changed.length ? t("Synced: {{what}}", { what: r.changed.join(", ") }) : t("Already in step with the primary"));
    },
    onError: showError,
  });
  const s = status.data;
  const promote = useMutation({
    mutationFn: (force: boolean) => unwrap(api.POST("/cluster/promote", { params: { query: { force } } })),
    onSuccess: (r) => {
      qc.setQueryData(["cluster"], r.cluster);
      qc.invalidateQueries({ queryKey: ["zones"] });
      showSaved(
        r.signed_zones.length
          ? t("This node is now the primary; it goes on signing {{zones}}", { zones: r.signed_zones.join(", ") })
          : t("This node is now the primary"),
      );
      if (r.unsigned_zones.length)
        modals.open({ title: t("Sign these zones again"), children: <Text size="sm">{t("They were signed on the old primary, and this node did not have their current keys: {{zones}}", { zones: r.unsigned_zones.join(", ") })}</Text> });
      if (r.unreachable_nodes.length)
        modals.open({ title: t("Some secondaries were not told"), children: <Text size="sm">{t("Remove them and join them again: {{nodes}}", { nodes: r.unreachable_nodes.join(", ") })}</Text> });
    },
    onError: showError,
  });
  const confirmLeave = () => {
    let force = false;
    modals.openConfirmModal({
      title: t("Leave the cluster?"),
      children: (
        <Stack gap="xs">
          <Text size="sm">{t("The primary is told, then this node's copies of the cluster's zones, the cluster TSIG key and the cluster's state are deleted.")}</Text>
          <Checkbox label={t("Leave even if the primary cannot be reached")} onChange={(e) => (force = e.currentTarget.checked)} />
        </Stack>
      ),
      labels: { confirm: t("Leave"), cancel: t("Cancel") },
      confirmProps: { color: "red" },
      onConfirm: () => leave.mutate(force),
    });
  };
  const confirmPromote = () => {
    let force = false;
    modals.openConfirmModal({
      title: t("Make this node the primary?"),
      children: (
        <Stack gap="xs">
          <Text size="sm">{t("The old primary is synced from and then leaves the cluster; this node's copies of the cluster's zones become primary zones and the other secondaries follow this node.")}</Text>
          <Checkbox
            label={t("The old primary is down: take over without it (zones signed there stay signed when this node has their keys, else they become unsigned)")}
            onChange={(e) => (force = e.currentTarget.checked)}
          />
        </Stack>
      ),
      labels: { confirm: t("Promote"), cancel: t("Cancel") },
      confirmProps: { color: "orange" },
      onConfirm: () => promote.mutate(force),
    });
  };
  const confirmRemove = () => {
    const others = (s?.nodes.length ?? 1) > 1;
    let force = false;
    modals.openConfirmModal({
      title: t("Delete the cluster?"),
      children: (
        <Stack gap="xs">
          <Text size="sm">{t("The cluster catalog zone, the cluster TSIG key and the cluster's state are deleted. The zones stay as ordinary zones, and so does the cluster zone.")}</Text>
          {others && <Checkbox label={t("Delete even though secondaries are still in the cluster")} onChange={(e) => (force = e.currentTarget.checked)} />}
        </Stack>
      ),
      labels: { confirm: t("Delete"), cancel: t("Cancel") },
      confirmProps: { color: "red" },
      onConfirm: () => remove.mutate(force),
    });
  };
  return (
    <>
      <PageHeader
        title={t("Cluster")}
        description={t("Several Netronym servers managed as one: the primary shares its zones and settings with the secondaries.")}
        actions={
          s?.initialized &&
          modify &&
          (s.role === "primary" ? (
            <Button color="red" variant="light" onClick={confirmRemove}>
              {t("Delete cluster")}
            </Button>
          ) : (
            <>
              <Button variant="default" loading={sync.isPending} onClick={() => sync.mutate()}>
                {t("Sync now")}
              </Button>
              <Button color="orange" variant="light" loading={promote.isPending} onClick={confirmPromote}>
                {t("Promote to primary")}
              </Button>
              <Button color="red" variant="light" loading={leave.isPending} onClick={confirmLeave}>
                {t("Leave cluster")}
              </Button>
            </>
          ))
        }
      />
      {s && !s.initialized && !modify && <Alert>{t("This node is not in a cluster.")}</Alert>}
      {s && !s.initialized && modify && (
        <Tabs defaultValue="create" keepMounted={false}>
          <Tabs.List mb="md">
            <Tabs.Tab value="create">{t("Create a cluster")}</Tabs.Tab>
            <Tabs.Tab value="join">{t("Join a cluster")}</Tabs.Tab>
          </Tabs.List>
          <Tabs.Panel value="create">
            <CreateForm onCreated={(n) => qc.setQueryData(["cluster"], n)} />
          </Tabs.Panel>
          <Tabs.Panel value="join">
            <JoinForm onJoined={(n) => qc.setQueryData(["cluster"], n)} />
          </Tabs.Panel>
        </Tabs>
      )}
      {s?.initialized && (
        <Stack>
          {s.role === "secondary" && (
            <Alert>
              {t("This node is a secondary. Filtering, users and roles, zone aliases, DNSBL lists, health checks, GeoIP groups, the shared DNS settings and the cluster's zones come from the primary; changes to them made here are sent to the primary. Listeners, TLS, the web service, DHCP, notifications, GeoIP and DNSBL files and logging stay this node's own.")}
            </Alert>
          )}
          <Group gap="xl">
            <Text>
              {t("Domain")}: <Code>{s.domain}</Code>
            </Text>
            <Text>
              {t("Catalog zone")}: {s.catalog_zone && <Link to={`/zones/${encodeURIComponent(s.catalog_zone)}`}>{s.catalog_zone}</Link>}
            </Text>
            <Text>
              {t("This node")}: <Badge variant="light">{s.role === "primary" ? t("Primary") : t("Secondary")}</Badge>
            </Text>
          </Group>
          <Card withBorder padding={0}>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t("Node")}</Table.Th>
                  <Table.Th>{t("Role")}</Table.Th>
                  <Table.Th>{t("Addresses")}</Table.Th>
                  <Table.Th>{t("Web service")}</Table.Th>
                  <Table.Th>{t("Last seen")}</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {s.nodes.map((n) => (
                  <Table.Tr key={n.id}>
                    <Table.Td>
                      {n.name} {n.is_self && <Badge size="xs" variant="outline">{t("this node")}</Badge>}
                    </Table.Td>
                    <Table.Td>{n.role === "primary" ? t("Primary") : t("Secondary")}</Table.Td>
                    <Table.Td>{n.addresses.join(", ")}</Table.Td>
                    <Table.Td>
                      <Code>{n.url}</Code>
                    </Table.Td>
                    <Table.Td>{n.is_self ? "—" : n.last_seen ? new Date(n.last_seen * 1000).toLocaleString() : t("never")}</Table.Td>
                    <Table.Td>
                      {modify && s.role === "primary" && n.role === "secondary" && (
                        <Button size="compact-xs" variant="subtle" color="red" onClick={() => confirmDelete(n.name, () => removeNode.mutate(n.id))}>
                          {t("Remove")}
                        </Button>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Card>
          {modify && <NodeSettings key={JSON.stringify(s.nodes.find((n) => n.is_self)) + s.heartbeat_interval_secs} status={s} />}
        </Stack>
      )}
    </>
  );
}
