// Listener probes, certificates, the watchdog and the support package of this server.
import { Alert, Badge, Button, Card, Checkbox, Group, List, Modal, Stack, Table, Text, Title, Tooltip } from "@mantine/core";
import { IconActivityHeartbeat, IconLifebuoy, IconRefresh } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../api/client";
import { useAuth } from "../auth";
import { apiFetch, saveBlob } from "../components/download";
import { agoText, dispositionName, latencyText, probeState, supportPackageUrl } from "../components/operations";
import { PageHeader } from "../components/PageHeader";
import { TlsStatus } from "../components/TlsStatus";
import { showError } from "../components/util";

type Operations = Awaited<ReturnType<typeof loadOperations>>;

function loadOperations() {
  return unwrap(api.GET("/system/operations"));
}

function ProbeBadge({ r }: { r: Operations["probes"]["results"][number] }) {
  const { t } = useTranslation();
  switch (probeState(r)) {
    case "ok":
      return (
        <Badge color="green" variant="light">
          {t("OK")}
        </Badge>
      );
    case "failing":
      return (
        <Badge color="red" variant="light">
          {r.failures_in_row > 1 ? t("Failing ({{n}} in a row)", { n: r.failures_in_row }) : t("Failing")}
        </Badge>
      );
    case "skipped":
      return (
        <Tooltip label={r.skipped} multiline w={280}>
          <Badge color="gray" variant="light">
            {t("Skipped")}
          </Badge>
        </Tooltip>
      );
    default:
      return (
        <Badge color="gray" variant="light">
          {t("Pending")}
        </Badge>
      );
  }
}

function ProbesCard({ data }: { data: Operations }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const run = useMutation({
    mutationFn: () => unwrap(api.POST("/system/probes/run")),
    onSuccess: (r) => qc.setQueryData(["operations"], r),
    onError: showError,
  });
  const probes = data.probes;
  const ago = (s?: number | null) => (s == null ? t("never") : agoText(s).replace(/^(\d+) (s|min|h|d) ago$/, (_, n, u) => t("{{n}} {{unit}} ago", { n, unit: u })));
  return (
    <Card withBorder padding="md">
      <Group justify="space-between" mb="xs">
        <Stack gap={0}>
          <Title order={5}>{t("Listener probes")}</Title>
          <Text size="xs" c="dimmed">
            {probes.enabled ? t("Every {{n}} s", { n: probes.interval_secs }) : t("Probes are off (Settings → Watchdog and probes)")}
            {probes.last_round != null && ` · ${t("last round {{when}}", { when: ago(probes.last_round) })}`}
          </Text>
        </Stack>
        <Button variant="light" size="xs" leftSection={<IconRefresh size={14} />} loading={run.isPending} onClick={() => run.mutate()}>
          {t("Probe now")}
        </Button>
      </Group>
      {probes.results.length === 0 ? (
        <Text size="sm" c="dimmed">
          {t("No listeners to probe yet.")}
        </Text>
      ) : (
        <Table.ScrollContainer minWidth={640}>
          <Table verticalSpacing={4} fz="sm" data-testid="probe-table">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Protocol")}</Table.Th>
                <Table.Th>{t("Address")}</Table.Th>
                <Table.Th>{t("Status")}</Table.Th>
                <Table.Th>{t("Latency")}</Table.Th>
                <Table.Th>{t("Last success")}</Table.Th>
                <Table.Th>{t("Error")}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {probes.results.map((r) => (
                <Table.Tr key={`${r.protocol}|${r.address}`} data-testid="probe-row">
                  <Table.Td>{r.protocol.toUpperCase()}</Table.Td>
                  <Table.Td ff="monospace">{r.address}</Table.Td>
                  <Table.Td>
                    <ProbeBadge r={r} />
                  </Table.Td>
                  <Table.Td>{latencyText(r.latency_ms)}</Table.Td>
                  <Table.Td>{ago(r.last_success)}</Table.Td>
                  <Table.Td>
                    <Text size="xs" c="red" truncate="end" maw={260} title={r.error ?? undefined}>
                      {r.error ?? ""}
                    </Text>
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

function WatchdogCard({ data }: { data: Operations }) {
  const { t } = useTranslation();
  const w = data.watchdog;
  const row = (label: string, value: string) => (
    <Group key={label} gap="xs" wrap="nowrap" align="baseline">
      <Text size="sm" c="dimmed" w={190}>
        {label}
      </Text>
      <Text size="sm" ff="monospace">
        {value}
      </Text>
    </Group>
  );
  return (
    <Card withBorder padding="md" data-testid="watchdog-card">
      <Title order={5} mb="xs">
        {t("Watchdog")}
      </Title>
      {w.stalled && (
        <Alert color="red" mb="sm" title={t("The server is stuck")}>
          {t("A check has not passed for the stall limit and the server was not restarted. The dump is the newest file in the watchdog folder.")}
        </Alert>
      )}
      <Stack gap={4}>
        {row(t("Watchdog"), w.enabled ? t("on") : t("off"))}
        {row(t("Action"), w.action)}
        {row(t("Stall limit"), `${w.stall_secs} s`)}
        {row(t("Restarts in the last hour"), `${w.restarts_last_hour} / ${w.max_restarts_per_hour}`)}
        {row(t("Last restart"), w.last_restart == null ? t("never") : new Date(w.last_restart * 1000).toLocaleString())}
        {row(t("Newest dump"), w.last_dump ? `watchdog/${w.last_dump}` : t("none"))}
        {row(t("Limit reached (this run)"), String(w.cap_reached_total))}
        {w.checks.map((c) => row(t("Check: {{name}}", { name: c.check }), t("passed {{n}} s ago", { n: c.age_secs })))}
        {row(t("systemd watchdog"), w.systemd_watchdog ? t("on") : t("off"))}
      </Stack>
      <Text size="xs" c="dimmed" mt="sm">
        {t("Dumps are in the data folder under watchdog/.")}
      </Text>
    </Card>
  );
}

function SupportPackage({ opened, onClose }: { opened: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const canLogs = can("logs");
  const [logs, setLogs] = useState(true);
  const [keep, setKeep] = useState(false);
  const download = useMutation({
    mutationFn: async () => {
      const r = await apiFetch(supportPackageUrl(logs && canLogs, keep), { method: "POST" });
      saveBlob(await r.blob(), dispositionName(r.headers.get("content-disposition")));
    },
    onSuccess: onClose,
    onError: showError,
  });
  return (
    <Modal opened={opened} onClose={onClose} title={t("Support package")} size="lg">
      <Stack gap="sm">
        <Text size="sm">{t("One .tar.gz for a bug report. Nothing is uploaded: you attach it yourself, so look inside first (MANIFEST.txt lists everything).")}</Text>
        <Checkbox label={t("Include recent server log lines")} checked={logs && canLogs} disabled={!canLogs} onChange={(e) => setLogs(e.currentTarget.checked)} description={canLogs ? undefined : t("Needs access to the server log.")} />
        <Checkbox label={t("Keep IP and MAC addresses")} checked={keep} onChange={(e) => setKeep(e.currentTarget.checked)} description={t("Otherwise they are replaced by labels such as lan4-1 in log lines, dumps and messages.")} />
        <div>
          <Text size="sm" fw={500}>
            {t("Inside")}
          </Text>
          <List size="sm">
            <List.Item>{t("version and system, the configuration with secrets masked, checks, certificates")}</List.Item>
            <List.Item>{t("probes, watchdog status and dumps, upstream health, server messages, metrics, counts")}</List.Item>
            <List.Item>{t("the end of the server log (host and domain names in it are not removed)")}</List.Item>
          </List>
        </div>
        <div>
          <Text size="sm" fw={500}>
            {t("Never inside")}
          </Text>
          <Text size="sm">{t("the query log, per-client statistics, DHCP leases, client and group definitions, zone contents, users and tokens")}</Text>
        </div>
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t("Cancel")}
          </Button>
          <Button leftSection={<IconLifebuoy size={16} />} loading={download.isPending} onClick={() => download.mutate()}>
            {t("Download")}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function SystemPage() {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const ops = useQuery({ queryKey: ["operations"], queryFn: loadOperations, refetchInterval: 15_000 });
  return (
    <>
      <PageHeader
        title={t("System")}
        description={t("Listener probes, certificates, the watchdog and support packages.")}
        actions={
          <Button variant="default" leftSection={<IconLifebuoy size={16} />} onClick={() => setOpen(true)}>
            {t("Support package")}
          </Button>
        }
      />
      {ops.data && (
        <Stack gap="md" maw={1000}>
          <ProbesCard data={ops.data} />
          <Card withBorder padding="md">
            <Group gap="xs">
              <IconActivityHeartbeat size={18} />
              <Title order={5}>{t("Certificates")}</Title>
            </Group>
            <TlsStatus warnDays={ops.data.cert_warn_days} />
            <Text size="sm" c="dimmed" mt="xs">
              {t("The certificates of encrypted DNS and the web service appear here when they are set up.")}
            </Text>
          </Card>
          <WatchdogCard data={ops.data} />
        </Stack>
      )}
      <SupportPackage opened={open} onClose={() => setOpen(false)} />
    </>
  );
}
