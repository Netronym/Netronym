// Unusual activity per device: what each device did that it does not usually do, with the evidence.
import {
  Alert, Badge, Button, Card, Checkbox, Drawer, Group, Modal, MultiSelect, NumberInput, Popover, Radio, SegmentedControl, Select, Stack, Switch, Table, Text, TextInput, Textarea, Title, Tooltip,
} from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { IconHelp, IconRefresh, IconSettings } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router";
import { api, unwrap } from "../api/client";
import { useAuth } from "../auth";
import {
  addressOf, ago, BASELINE_KINDS, detailWithoutNames, KIND_TITLE, KINDS, muteScope, networkOf, num, scopeText, untilFrom, windowText,
  type AnomalyFinding, type AnomalyKind, type AnomalyMute, type AnomalyMuteInfo, type MuteScope, type UntilChoice,
} from "../components/anomalies";
import { CLASS_ICON, CLASS_LABEL } from "../components/device";
import { ListInput } from "../components/ListInput";
import { NodeSelect } from "../components/NodeSelect";
import { PageHeader } from "../components/PageHeader";
import { queryLogLink } from "../components/querylinks";
import { confirmDelete, showError, showSaved, when } from "../components/util";

type State = "open" | "acknowledged" | "muted" | "all";

/** The evidence of a finding, in a popover. */
function Why({ f }: { f: AnomalyFinding }) {
  const { t } = useTranslation();
  return (
    <Popover width={380} position="bottom" withArrow shadow="md" withinPortal>
      <Popover.Target>
        <Button size="compact-xs" variant="subtle" leftSection={<IconHelp size={14} />}>
          {t("Why?")}
        </Button>
      </Popover.Target>
      <Popover.Dropdown data-testid="anomaly-why">
        <Stack gap={6}>
          <Text size="sm">{detailWithoutNames(f.detail, f.samples)}</Text>
          {BASELINE_KINDS.includes(f.kind) && (
            <Text size="sm">
              {t("Seen {{observed}}, usually {{usual}} ± {{spread}}, the bar was {{threshold}}.", {
                observed: num(f.observed),
                usual: num(f.usual),
                spread: num(f.spread),
                threshold: num(f.threshold),
              })}
            </Text>
          )}
          <Text size="xs" c="dimmed">
            {t("Window: {{length}} from {{start}}.", { length: windowText(f.window_secs), start: when(f.first_seen) })}
          </Text>
          {f.samples.length > 0 && (
            <div>
              <Text size="xs" fw={600}>
                {t("Names")}
              </Text>
              {f.samples.map((s) => (
                <Text key={s} size="xs" component={Link} to={queryLogLink({ client: addressOf(f.device), name: s })} style={{ display: "block", overflowWrap: "anywhere" }}>
                  {s}
                </Text>
              ))}
            </div>
          )}
          {f.muted_by && (
            <Text size="xs" c="dimmed">
              {t("Muted by {{name}}.", { name: f.muted_by })}
            </Text>
          )}
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}

function untilChoices(t: (s: string) => string): { value: UntilChoice; label: string }[] {
  return [
    { value: "never", label: t("Never") },
    { value: "1d", label: t("1 day") },
    { value: "7d", label: t("7 days") },
    { value: "30d", label: t("30 days") },
    { value: "date", label: t("Until a date") },
  ];
}

function MuteModal({ f, onClose }: { f: AnomalyFinding; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const who = f.device_name ?? f.client ?? f.device;
  const [name, setName] = useState(`${who} – ${t(KIND_TITLE[f.kind])}`);
  const [scope, setScope] = useState<MuteScope>("device");
  const [network, setNetwork] = useState(networkOf(f.device));
  const [kinds, setKinds] = useState<string[]>([f.kind]);
  const [until, setUntil] = useState<UntilChoice>("never");
  const [date, setDate] = useState("");
  const [comment, setComment] = useState("");
  const save = useMutation({
    mutationFn: () => {
      const body: AnomalyMute = {
        name: name.trim(),
        ...muteScope(f, scope, network),
        kinds: kinds as AnomalyKind[],
        until: untilFrom(until, new Date(), date) ?? null,
        comment: comment.trim() || null,
      };
      return unwrap(api.POST("/anomalies/mutes", { body }));
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["anomalies"] });
      void qc.invalidateQueries({ queryKey: ["settings"] });
      showSaved();
      onClose();
    },
    onError: showError,
  });
  return (
    <Modal opened onClose={onClose} title={t("Mute findings")} size="lg">
      <Stack>
        <Text size="sm" c="dimmed">
          {t("Muted findings are kept and listed, but not counted as open and never notified. A mute applies to what happens from now on.")}
        </Text>
        <TextInput label={t("Name")} value={name} onChange={(e) => setName(e.currentTarget.value)} maxLength={64} data-autofocus />
        <Radio.Group label={t("Covers")} value={scope} onChange={(v) => setScope(v as MuteScope)}>
          <Stack gap={4} mt={4}>
            <Radio value="device" label={t("This device")} />
            {f.group && <Radio value="group" label={t("Its group ({{group}})", { group: f.group })} />}
            <Radio value="network" label={t("A network")} />
          </Stack>
        </Radio.Group>
        {scope === "network" && <TextInput label={t("Network")} description={t("An address or a network such as 192.168.1.0/24")} value={network} onChange={(e) => setNetwork(e.currentTarget.value)} />}
        <MultiSelect
          label={t("Kinds")}
          description={t("Empty: every kind")}
          data={KINDS.map((k) => ({ value: k, label: t(KIND_TITLE[k]) }))}
          value={kinds}
          onChange={setKinds}
          clearable
        />
        <Select label={t("Until")} allowDeselect={false} data={untilChoices(t)} value={until} onChange={(v) => setUntil((v ?? "never") as UntilChoice)} />
        {until === "date" && <TextInput type="date" label={t("Date")} value={date} onChange={(e) => setDate(e.currentTarget.value)} />}
        <Textarea label={t("Comment")} autosize minRows={1} value={comment} onChange={(e) => setComment(e.currentTarget.value)} />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t("Cancel")}
          </Button>
          <Button loading={save.isPending} disabled={!name.trim() || (scope === "network" && !network.trim()) || (until === "date" && !date)} onClick={() => save.mutate()}>
            {t("Save")}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function RelearnModal({ f, onClose }: { f: AnomalyFinding; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const run = useMutation({
    mutationFn: () => unwrap(api.POST("/anomalies/relearn", { params: { query: { node: f.node ?? undefined } }, body: { device: f.device } })),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["anomalies"] }),
    onError: showError,
  });
  const r = run.data;
  return (
    <Modal opened onClose={onClose} title={t("Relearn this device's usual traffic")}>
      <Stack>
        <Text size="sm">
          {t("It forgets this device's usual query rate, domain volumes and daily new domains; findings stay. The next hours and days are learned again.")}
        </Text>
        <Text size="sm" fw={600}>
          {f.device_name ? `${f.device_name} (${f.device})` : f.device}
        </Text>
        {r && (
          <Alert color="green" data-testid="relearn-result">
            {t("Forgot {{hours}} hourly rate baselines, {{domains}} domain volume baselines and {{daily}} daily baseline.", { hours: r.hours, domains: r.domains, daily: r.daily })}
          </Alert>
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {r ? t("Close") : t("Cancel")}
          </Button>
          {!r && (
            <Button color="red" loading={run.isPending} onClick={() => run.mutate()}>
              {t("Relearn")}
            </Button>
          )}
        </Group>
      </Stack>
    </Modal>
  );
}

function MutesCard({ mutes }: { mutes: AnomalyMuteInfo[] }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const del = useMutation({
    mutationFn: (name: string) => unwrap(api.DELETE("/anomalies/mutes/{name}", { params: { path: { name } } })),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["anomalies"] });
      void qc.invalidateQueries({ queryKey: ["settings"] });
    },
    onError: showError,
  });
  return (
    <Card withBorder padding="md" mt="md" data-testid="anomaly-mutes">
      <Title order={5} mb="xs">
        {t("Mutes")}
      </Title>
      {mutes.length === 0 ? (
        <Text size="sm" c="dimmed">
          {t("No mutes.")}
        </Text>
      ) : (
        <Table.ScrollContainer minWidth={560}>
          <Table aria-label={t("Mutes")}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Name")}</Table.Th>
                <Table.Th>{t("Covers")}</Table.Th>
                <Table.Th>{t("Kinds")}</Table.Th>
                <Table.Th>{t("Until")}</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {mutes.map((m) => (
                <Table.Tr key={m.name}>
                  <Table.Td>{m.name}</Table.Td>
                  <Table.Td>
                    <Text size="sm">{scopeText(m, (g) => t("group {{group}}", { group: g }))}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{m.kinds.length ? m.kinds.map((k) => t(KIND_TITLE[k])).join(", ") : t("Every kind")}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Group gap={6}>
                      <Text size="sm">{m.until ? when(m.until) : t("Never")}</Text>
                      {m.expired && (
                        <Badge size="sm" color="gray">
                          {t("expired")}
                        </Badge>
                      )}
                    </Group>
                  </Table.Td>
                  <Table.Td>
                    {can("settings", "modify") && (
                      <Button size="compact-xs" variant="subtle" color="red" onClick={() => confirmDelete(m.name, () => del.mutate(m.name))}>
                        {t("Delete")}
                      </Button>
                    )}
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

type Json = Record<string, unknown>;

/** The `[anomalies]` settings (everything but the mutes, which have their own card). */
function SettingsDrawer({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const settings = useQuery({ queryKey: ["settings"], queryFn: () => unwrap(api.GET("/settings")) as Promise<Json> });
  const [enabled, setEnabled] = useState(true);
  const [sensitivity, setSensitivity] = useState("normal");
  const [days, setDays] = useState<number | string>(7);
  const [off, setOff] = useState<string[]>([]);
  const [perMinute, setPerMinute] = useState<number | string>(30);
  const [percent, setPercent] = useState<number | string>(50);
  const [ignore, setIgnore] = useState<string[]>([]);
  const loaded = settings.data !== undefined;
  useEffect(() => {
    if (!settings.data) return;
    const a = (settings.data.anomalies ?? {}) as Json;
    setEnabled((a.enabled as boolean | undefined) ?? true);
    setSensitivity((a.sensitivity as string | undefined) ?? "normal");
    setDays((a.learning_days as number | undefined) ?? 7);
    setOff((a.disabled_kinds as string[] | undefined) ?? []);
    setPerMinute((a.nxdomain_per_minute as number | undefined) ?? 30);
    setPercent((a.nxdomain_percent as number | undefined) ?? 50);
    setIgnore((a.ignore_domains as string[] | undefined) ?? []);
  }, [loaded]); // eslint-disable-line react-hooks/exhaustive-deps
  const save = useMutation({
    mutationFn: () =>
      unwrap(
        api.PATCH("/settings", {
          body: {
            anomalies: {
              enabled,
              sensitivity,
              learning_days: Number(days),
              disabled_kinds: off,
              nxdomain_per_minute: Number(perMinute),
              nxdomain_percent: Number(percent),
              ignore_domains: ignore,
            },
          } as never,
        }),
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["anomalies"] });
      void qc.invalidateQueries({ queryKey: ["settings"] });
      showSaved();
      onClose();
    },
    onError: showError,
  });
  return (
    <Drawer opened onClose={onClose} position="right" size="md" title={t("Unusual activity settings")}>
      <Stack>
        <Switch label={t("Watch for unusual activity")} checked={enabled} onChange={(e) => setEnabled(e.currentTarget.checked)} />
        <Select
          label={t("Sensitivity")}
          allowDeselect={false}
          value={sensitivity}
          onChange={(v) => setSensitivity(v ?? "normal")}
          data={[
            { value: "low", label: t("Low (fewer findings)") },
            { value: "normal", label: t("Normal") },
            { value: "high", label: t("High (more findings)") },
          ]}
        />
        <NumberInput label={t("Learning days")} description={t("A device is watched this long before it can raise findings other than NXDOMAIN storms")} min={1} max={60} value={days} onChange={setDays} />
        <Checkbox.Group label={t("Look for")} value={KINDS.filter((k) => !off.includes(k))} onChange={(on) => setOff(KINDS.filter((k) => !on.includes(k)))}>
          <Stack gap={4} mt={4}>
            {KINDS.map((k) => (
              <Checkbox key={k} value={k} label={t(KIND_TITLE[k])} />
            ))}
          </Stack>
        </Checkbox.Group>
        <NumberInput label={t("NXDOMAIN answers per minute")} description={t("A storm needs at least this many in a minute...")} min={5} max={10000} value={perMinute} onChange={setPerMinute} />
        <NumberInput label={t("NXDOMAIN share of the device's queries (%)")} description={t("...and this share of the minute's queries")} min={1} max={100} value={percent} onChange={setPercent} />
        <ListInput label={t("Ignored domains")} description={t("Registrable domains such as apple.com, never reported for the domain kinds")} placeholder="apple.com, time.windows.com" value={ignore} onChange={setIgnore} sort />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t("Cancel")}
          </Button>
          <Button loading={save.isPending} disabled={!loaded} onClick={() => save.mutate()}>
            {t("Save")}
          </Button>
        </Group>
      </Stack>
    </Drawer>
  );
}

export function AnomaliesPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const node = params.get("node") ?? "";
  const [state, setState] = useState<State>("open");
  const [kind, setKind] = useState<string | null>(null);
  const [device, setDevice] = useState("");
  const [debounced] = useDebouncedValue(device, 300);
  const [muting, setMuting] = useState<AnomalyFinding | null>(null);
  const [relearning, setRelearning] = useState<AnomalyFinding | null>(null);
  const [settings, setSettings] = useState(false);
  const list = useQuery({
    queryKey: ["anomalies", node, state, kind, debounced],
    queryFn: () =>
      unwrap(
        api.GET("/anomalies", {
          params: { query: { state, kind: (kind as AnomalyKind | null) ?? undefined, device: debounced || undefined, limit: 200, node: node || undefined } },
        }),
      ),
    refetchInterval: 30_000,
  });
  const ack = useMutation({
    mutationFn: (v: { f: AnomalyFinding; acknowledged: boolean }) =>
      unwrap(api.POST("/anomalies/acknowledge", { params: { query: { node: v.f.node ?? undefined } }, body: { ids: [v.f.id], acknowledged: v.acknowledged } })),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["anomalies"] }),
    onError: showError,
  });
  const data = list.data;
  const modify = can("logs", "modify");
  const setNode = (v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set("node", v);
    else next.delete("node");
    setParams(next, { replace: true });
  };
  return (
    <>
      <PageHeader
        title={t("Unusual activity")}
        description={t("What a device did that it does not usually do, learned from its own past traffic and explained with the evidence. Nothing is blocked or changed.")}
        actions={
          <Group gap="xs">
            <NodeSelect value={node} onChange={setNode} />
            {can("settings", "modify") && (
              <Button variant="default" leftSection={<IconSettings size={16} />} onClick={() => setSettings(true)}>
                {t("Settings")}
              </Button>
            )}
            <Tooltip label={t("Refresh")}>
              <Button variant="default" px={8} aria-label={t("Refresh")} onClick={() => void list.refetch()}>
                <IconRefresh size={18} />
              </Button>
            </Tooltip>
          </Group>
        }
      />
      {data && !data.enabled && (
        <Alert color="yellow" mb="md" title={t("Switched off")}>
          {t("Nothing new is observed.")}{" "}
          {can("settings", "modify") && (
            <Button size="compact-xs" variant="light" onClick={() => setSettings(true)}>
              {t("Open the settings")}
            </Button>
          )}
        </Alert>
      )}
      {data && data.enabled && data.learning > 0 && (
        <Alert color="blue" mb="md">
          {t("{{n}} devices are still learning their usual traffic (the first {{days}} days).", { n: data.learning, days: data.learning_days })}
        </Alert>
      )}
      {data && (data.dropped > 0 || data.notifications_suppressed > 0) && (
        <Alert color="orange" mb="md">
          {data.dropped > 0 && <div>{t("{{n}} queries were not observed because the queue was full.", { n: data.dropped })}</div>}
          {data.notifications_suppressed > 0 && <div>{t("{{n}} notifications were not sent because of the hourly limit.", { n: data.notifications_suppressed })}</div>}
        </Alert>
      )}
      {data && (data.unreachable_nodes?.length ?? 0) > 0 && (
        <Alert color="orange" mb="md">
          {t("Not reachable: {{nodes}}", { nodes: (data.unreachable_nodes ?? []).join(", ") })}
        </Alert>
      )}
      <Card withBorder mb="md">
        <Group align="flex-end" wrap="wrap">
          <SegmentedControl
            aria-label={t("State")}
            value={state}
            onChange={(v) => setState(v as State)}
            data={[
              { value: "open", label: t("Open") },
              { value: "acknowledged", label: t("Acknowledged") },
              { value: "muted", label: t("Muted") },
              { value: "all", label: t("All") },
            ]}
          />
          <Select
            aria-label={t("Kind")}
            placeholder={t("Every kind")}
            clearable
            value={kind}
            onChange={setKind}
            data={KINDS.map((k) => ({ value: k, label: t(KIND_TITLE[k]) }))}
          />
          <TextInput aria-label={t("Device")} placeholder={t("Device: address or name")} value={device} onChange={(e) => setDevice(e.currentTarget.value)} />
        </Group>
      </Card>
      <Card withBorder padding="md">
        {list.isPending ? (
          <Text c="dimmed">{t("Loading…")}</Text>
        ) : (data?.findings.length ?? 0) === 0 ? (
          <Text c="dimmed" ta="center" py="md">
            {t("Nothing unusual.")}
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={820}>
            <Table aria-label={t("Unusual activity")} verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t("Device")}</Table.Th>
                  <Table.Th>{t("What")}</Table.Th>
                  <Table.Th>{t("Domain")}</Table.Th>
                  <Table.Th>{t("When")}</Table.Th>
                  {node === "cluster" && <Table.Th>{t("Node")}</Table.Th>}
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {data?.findings.map((f) => {
                  const Ico = f.device_class ? CLASS_ICON[f.device_class] : null;
                  return (
                    <Table.Tr key={`${f.node ?? ""}/${f.id}`}>
                      <Table.Td>
                        <Stack gap={0}>
                          <Group gap={6} wrap="nowrap">
                            {Ico && <Ico size={16} aria-hidden />}
                            <Text size="sm" fw={500}>
                              {f.device_name ?? f.device}
                            </Text>
                          </Group>
                          {f.device_name && (
                            <Text size="xs" c="dimmed">
                              {f.device}
                            </Text>
                          )}
                          {f.device_class && (
                            <Badge size="xs" variant="light" tt="none" w="fit-content">
                              {t(CLASS_LABEL[f.device_class])}
                            </Badge>
                          )}
                        </Stack>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm">{t(KIND_TITLE[f.kind])}</Text>
                        <Group gap={4}>
                          {f.acknowledged && (
                            <Badge size="xs" color="gray" title={when(f.acknowledged.at)}>
                              {t("acknowledged by {{by}}", { by: f.acknowledged.by })}
                            </Badge>
                          )}
                          {f.muted_by && (
                            <Badge size="xs" color="gray" variant="outline">
                              {t("muted: {{name}}", { name: f.muted_by })}
                            </Badge>
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" ff="monospace" c={f.domain ? undefined : "dimmed"} style={{ overflowWrap: "anywhere" }}>
                          {f.domain || "—"}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Tooltip label={t("First seen {{when}}", { when: when(f.first_seen) })}>
                          <Text size="sm">
                            {ago(f.last_seen)}
                            {f.count > 1 && ` ×${f.count}`}
                          </Text>
                        </Tooltip>
                      </Table.Td>
                      {node === "cluster" && <Table.Td>{f.node}</Table.Td>}
                      <Table.Td>
                        <Group gap={2} wrap="nowrap" justify="flex-end">
                          <Why f={f} />
                          {modify &&
                            (f.acknowledged ? (
                              <Button size="compact-xs" variant="subtle" loading={ack.isPending} onClick={() => ack.mutate({ f, acknowledged: false })}>
                                {t("Undo")}
                              </Button>
                            ) : (
                              <Button size="compact-xs" variant="subtle" loading={ack.isPending} onClick={() => ack.mutate({ f, acknowledged: true })}>
                                {t("Acknowledge")}
                              </Button>
                            ))}
                          {can("settings", "modify") && (
                            <Button size="compact-xs" variant="subtle" onClick={() => setMuting(f)}>
                              {t("Mute…")}
                            </Button>
                          )}
                          {modify && (
                            <Button size="compact-xs" variant="subtle" onClick={() => setRelearning(f)}>
                              {t("Relearn")}
                            </Button>
                          )}
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>
      <MutesCard mutes={data?.mutes ?? []} />
      {muting && <MuteModal f={muting} onClose={() => setMuting(null)} />}
      {relearning && <RelearnModal f={relearning} onClose={() => setRelearning(null)} />}
      {settings && <SettingsDrawer onClose={() => setSettings(false)} />}
    </>
  );
}
