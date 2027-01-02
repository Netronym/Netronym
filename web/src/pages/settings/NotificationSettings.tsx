// Notification channels, the server messages that use them and the DHCP lease templates
// (`[notifications]` in netronym.toml, through GET/PATCH /settings).
import { Alert, Badge, Button, Card, Code, Group, Modal, MultiSelect, NumberInput, PasswordInput, Select, SimpleGrid, Stack, Switch, Table, Text, Textarea, TextInput, Title } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { ListInput } from "../../components/ListInput";
import { confirmDelete, showError } from "../../components/util";
import i18n from "../../i18n";

type Json = Record<string, unknown>;
type Channel = Schemas["ChannelConfig"];
type ChannelType = Schemas["ChannelType"];
interface EventSetting {
  enabled?: boolean;
  channels?: string[];
}

const SECRET = "********";

const TYPES: { value: ChannelType; label: string }[] = [
  { value: "smtp", label: "E-mail (SMTP)" },
  { value: "gotify", label: "Gotify" },
  { value: "ntfy", label: "ntfy" },
  { value: "webhook", label: "Webhook" },
  { value: "discord", label: "Discord" },
  { value: "slack", label: "Slack" },
  { value: "mattermost", label: "Mattermost" },
  { value: "telegram", label: "Telegram" },
];

/** The server messages that can send notifications (notifications::EVENTS on the server). */
export const EVENTS: [string, string][] = [
  ["restart_needed", "Changed settings wait for a restart"],
  ["filter_list_failed", "A filter list could not be refreshed"],
  ["filter_list_on_mirror", "A filter list comes from a mirror"],
  ["filter_list_duplicates", "Filter lists are downloaded twice"],
  ["filter_list_stale", "A filter list has not changed for a long time"],
  ["blocked_service_missing", "A blocked service is not in the service catalog"],
  ["catalog_failed", "The list and service catalogs could not be downloaded"],
  ["low_disk", "Low disk space"],
  ["low_memory", "Low memory"],
  ["rate_limited", "Clients are rate limited"],
  ["queries_not_logged", "Queries were not logged"],
  ["certificate_expired", "A certificate expired"],
  ["certificate_expiring", "A certificate expires soon"],
  ["certificate_unreadable", "A certificate cannot be read"],
  ["update_available", "A newer Netronym release is available"],
  ["client_source_failed", "A device name source could not be read"],
  ["trust_anchor_refresh_failed", "The root trust anchor refresh failed"],
  ["health_check_down", "A health check failed"],
  ["health_check_up", "A health check passed again"],
  ["device_anomaly", "A device shows unusual activity"],
  ["listener_probe_failed", "A listener does not answer its own probe"],
  ["watchdog_restarted", "The watchdog restarted the server"],
  ["watchdog_stalled", "The server is stuck and was not restarted"],
  ["upstream_disagrees", "An upstream's answers often differ from another upstream's"],
];

const DEFAULT_TITLE = "{KIND} in DHCP scope {SCOPE_NAME}";
const DEFAULT_BODY = "{HOST_NAME} ({HARDWARE_ADDRESS}, {VENDOR}) got {IP_ADDRESS} until {LEASE_EXPIRES}.";
const TEMPLATE_FIELDS = "{SCOPE_NAME} {HOST_NAME} {IP_ADDRESS} {HARDWARE_ADDRESS} {VENDOR} {LEASE_OBTAINED} {LEASE_EXPIRES} {COMMENTS} {KIND}";

/** The channel without empty fields and defaults, as the configuration keeps it. */
function clean(c: Channel): Channel {
  const out: Json = {};
  for (const [k, v] of Object.entries(c)) {
    if (v === null || v === undefined || v === "") continue;
    if (Array.isArray(v) && v.length === 0) continue;
    if (typeof v === "object" && !Array.isArray(v) && Object.keys(v).length === 0) continue;
    if (k === "enabled" && v === true) continue;
    out[k] = v;
  }
  return out as unknown as Channel;
}

/** Keeps only the fields `type` takes (the server refuses the others). */
const FIELDS: Record<ChannelType, (keyof Channel)[]> = {
  smtp: ["server", "port", "security", "username", "password", "from", "from_name", "to"],
  gotify: ["url", "token", "priority"],
  ntfy: ["url", "topic", "token", "username", "password", "priority"],
  webhook: ["url", "method", "headers"],
  discord: ["webhook_url"],
  slack: ["webhook_url"],
  mattermost: ["webhook_url", "channel", "username", "icon_url"],
  telegram: ["bot_token", "chat_id", "url"],
};

function forType(c: Channel): Channel {
  const keep = new Set<string>(["name", "type", "enabled", ...FIELDS[c.type]]);
  return clean(Object.fromEntries(Object.entries(c).filter(([k]) => keep.has(k))) as unknown as Channel);
}

function showResult(r: { ok: boolean; detail: string }) {
  notifications.show({
    color: r.ok ? "green" : "red",
    title: r.ok ? i18n.t("Test message sent") : i18n.t("Test failed"),
    message: r.detail,
    autoClose: r.ok ? 5000 : 10000,
  });
}

function HeadersInput({ value, onChange, disabled }: { value: Record<string, string>; onChange: (v: Record<string, string>) => void; disabled: boolean }) {
  const { t } = useTranslation();
  const [text, setText] = useState(
    Object.entries(value)
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n"),
  );
  return (
    <Textarea
      label={t("Headers")}
      description={t("One per line, Name: value. Values show as ******** and stay as they are unless replaced")}
      placeholder="Authorization: Bearer ..."
      autosize
      minRows={2}
      disabled={disabled}
      styles={{ input: { fontFamily: "monospace" } }}
      value={text}
      onChange={(e) => {
        const v = e.currentTarget.value;
        setText(v);
        const out: Record<string, string> = {};
        for (const line of v.split("\n")) {
          const i = line.indexOf(":");
          if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
        }
        onChange(out);
      }}
    />
  );
}

function ChannelEditor({ initial, names, modify, onSave, onClose }: { initial: Channel | null; names: string[]; modify: boolean; onSave: (c: Channel) => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation();
  const [c, setC] = useState<Channel>(initial ?? { name: "", type: "webhook" });
  const [saving, setSaving] = useState(false);
  const set = (patch: Partial<Channel>) => setC({ ...c, ...patch });
  const has = (f: keyof Channel) => FIELDS[c.type].includes(f);
  const text = (f: keyof Channel, label: string, extra: { placeholder?: string; description?: string; required?: boolean } = {}) =>
    has(f) && <TextInput label={t(label)} {...extra} disabled={!modify} value={(c[f] as string | null | undefined) ?? ""} onChange={(e) => set({ [f]: e.currentTarget.value || null })} />;
  const secret = (f: keyof Channel, label: string, required = false) =>
    has(f) && (
      <PasswordInput
        label={t(label)}
        required={required}
        description={c[f] === SECRET ? t("Saved; ******** keeps it, or type a new one") : undefined}
        disabled={!modify}
        value={(c[f] as string | null | undefined) ?? ""}
        onChange={(e) => set({ [f]: e.currentTarget.value || null })}
      />
    );
  const duplicate = names.some((n) => n.toLowerCase() === c.name.trim().toLowerCase() && n.toLowerCase() !== (initial?.name ?? "").toLowerCase());
  const test = useMutation({
    mutationFn: () => unwrap(api.POST("/settings/notifications/test", { body: { config: forType(c), channel: initial?.name ?? null } })),
    onSuccess: showResult,
    onError: showError,
  });
  return (
    <Stack>
      <SimpleGrid cols={2}>
        <TextInput label={t("Name")} required disabled={!modify} error={duplicate ? t("Another channel has this name") : undefined} value={c.name} onChange={(e) => set({ name: e.currentTarget.value })} />
        <Select label={t("Type")} disabled={!modify} allowDeselect={false} data={TYPES.map((x) => ({ value: x.value, label: t(x.label) }))} value={c.type} onChange={(v) => v && set({ type: v as ChannelType })} />
      </SimpleGrid>
      {initial && initial.name !== c.name.trim() && <Alert color="orange">{t("Renaming a channel needs its secrets typed again, and events and scopes that name it changed.")}</Alert>}
      <Switch label={t("Enabled")} disabled={!modify} checked={c.enabled ?? true} onChange={(e) => set({ enabled: e.currentTarget.checked })} />
      {c.type === "smtp" && (
        <>
          <SimpleGrid cols={3}>
            {text("server", "Mail server", { placeholder: "mail.example.com", required: true })}
            <Select
              label={t("Security")}
              disabled={!modify}
              data={[
                { value: "starttls", label: "STARTTLS" },
                { value: "tls", label: "TLS" },
                { value: "none", label: t("None") },
              ]}
              placeholder="STARTTLS"
              clearable
              value={c.security ?? null}
              onChange={(v) => set({ security: (v as Channel["security"]) ?? null })}
            />
            <NumberInput label={t("Port")} disabled={!modify} placeholder={c.security === "tls" ? "465" : c.security === "none" ? "25" : "587"} min={1} max={65535} value={c.port ?? ""} onChange={(v) => set({ port: v === "" ? null : Number(v) })} />
          </SimpleGrid>
          <SimpleGrid cols={2}>
            {text("username", "Username")}
            {secret("password", "Password")}
            {text("from", "From address", { placeholder: "dns@example.com", required: true })}
            {text("from_name", "From name", { placeholder: "Netronym" })}
          </SimpleGrid>
          <ListInput label={t("Recipients")} disabled={!modify} placeholder="admin@example.com" value={c.to ?? []} onChange={(v) => set({ to: v })} />
        </>
      )}
      {c.type === "gotify" && (
        <>
          {text("url", "Gotify server", { placeholder: "https://gotify.example.com", required: true })}
          {secret("token", "Application token", true)}
          <NumberInput label={t("Priority")} disabled={!modify} placeholder="5" min={0} max={10} value={c.priority ?? ""} onChange={(v) => set({ priority: v === "" ? null : Number(v) })} />
        </>
      )}
      {c.type === "ntfy" && (
        <>
          <SimpleGrid cols={2}>
            {text("url", "ntfy server", { placeholder: "https://ntfy.sh" })}
            {text("topic", "Topic", { required: true })}
          </SimpleGrid>
          {secret("token", "Access token")}
          <SimpleGrid cols={2}>
            {text("username", "Username", { description: t("Or a username and password instead of a token") })}
            {secret("password", "Password")}
          </SimpleGrid>
          <NumberInput label={t("Priority")} disabled={!modify} placeholder="3" min={1} max={5} value={c.priority ?? ""} onChange={(v) => set({ priority: v === "" ? null : Number(v) })} />
        </>
      )}
      {c.type === "webhook" && (
        <>
          {text("url", "URL", { placeholder: "https://example.com/hooks/dns", required: true, description: t("Receives JSON: event, title, message, fields, time") })}
          <Select label={t("Method")} disabled={!modify} data={["POST", "PUT"]} placeholder="POST" clearable value={c.method ?? null} onChange={(v) => set({ method: v })} />
          <HeadersInput value={c.headers ?? {}} onChange={(headers) => set({ headers })} disabled={!modify} />
        </>
      )}
      {(c.type === "discord" || c.type === "slack" || c.type === "mattermost") && secret("webhook_url", "Incoming webhook URL", true)}
      {c.type === "mattermost" && (
        <SimpleGrid cols={3}>
          {text("channel", "Channel", { placeholder: t("the webhook's") })}
          {text("username", "Post as", { placeholder: "netronym" })}
          {text("icon_url", "Icon URL")}
        </SimpleGrid>
      )}
      {c.type === "telegram" && (
        <>
          {secret("bot_token", "Bot token", true)}
          {text("chat_id", "Chat ID", { placeholder: "-1001234567890 or @channel", required: true })}
          {text("url", "Bot API", { placeholder: "https://api.telegram.org" })}
        </>
      )}
      <Group justify="space-between">
        <Button variant="light" loading={test.isPending} disabled={!modify || !c.name.trim()} onClick={() => test.mutate()}>
          {t("Send test")}
        </Button>
        <Group>
          <Button variant="default" onClick={onClose}>
            {t("Cancel")}
          </Button>
          {modify && (
            <Button
              loading={saving}
              disabled={!c.name.trim() || duplicate}
              onClick={() => {
                setSaving(true);
                onSave(forType({ ...c, name: c.name.trim() }))
                  .then(onClose)
                  .catch(() => undefined)
                  .finally(() => setSaving(false));
              }}
            >
              {t("Save")}
            </Button>
          )}
        </Group>
      </Group>
    </Stack>
  );
}

export function NotificationSettings({ settings, modify, onSave }: { settings: Json; modify: boolean; onSave: (patch: Json) => Promise<unknown> }) {
  const { t } = useTranslation();
  const n = (settings.notifications ?? {}) as { channel?: Channel[]; events?: Record<string, EventSetting>; templates?: { dhcp_title?: string; dhcp_body?: string } };
  const channels = n.channel ?? [];
  const names = channels.map((c) => c.name);
  const [editing, setEditing] = useState<Channel | null | undefined>(undefined);
  const [events, setEvents] = useState<Record<string, EventSetting>>(n.events ?? {});
  const [title, setTitle] = useState(n.templates?.dhcp_title ?? "");
  const [body, setBody] = useState(n.templates?.dhcp_body ?? "");
  const saveChannels = (list: Channel[]) => onSave({ notifications: { channel: list.length ? list : null } });
  const test = useMutation({
    mutationFn: (name: string) => unwrap(api.POST("/settings/notifications/test", { body: { channel: name } })),
    onSuccess: showResult,
    onError: showError,
  });
  /** Deletes a channel, and takes it out of the server messages that name it. */
  const removeChannel = (name: string) => {
    const without: Record<string, EventSetting> = {};
    for (const [code, e] of Object.entries(events)) without[code] = { ...e, channels: (e.channels ?? []).filter((x) => x !== name) };
    const list = channels.filter((x) => x.name !== name);
    onSave({ notifications: { channel: list.length ? list : null, events: eventsPatch(without) } })
      .then(() => setEvents(without))
      .catch(() => undefined);
  };
  const setEvent = (code: string, patch: EventSetting) => setEvents({ ...events, [code]: { ...events[code], ...patch } });
  const eventsPatch = (from: Record<string, EventSetting> = events) => {
    const out: Record<string, EventSetting | null> = {};
    for (const [code] of EVENTS) {
      const e = from[code] ?? {};
      const list = e.channels ?? [];
      // A merge patch: null removes what is off or empty.
      out[code] = e.enabled || list.length ? ({ enabled: e.enabled ? true : null, channels: list.length ? list : null } as unknown as EventSetting) : null;
    }
    return out;
  };
  return (
    <Stack maw={900}>
      <Card withBorder>
        <Group justify="space-between" mb="sm">
          <div>
            <Title order={5}>{t("Channels")}</Title>
            <Text size="sm" c="dimmed">
              {t("Where notifications go: DHCP scopes and server messages choose channels (none chosen: every enabled channel).")}
            </Text>
          </div>
          {modify && (
            <Button size="xs" onClick={() => setEditing(null)}>
              {t("Add a channel")}
            </Button>
          )}
        </Group>
        {channels.length === 0 ? (
          <Text c="dimmed" size="sm">
            {t("No channels yet.")}
          </Text>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Name")}</Table.Th>
                <Table.Th>{t("Type")}</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {channels.map((c) => (
                <Table.Tr key={c.name} data-testid="notification-channel">
                  <Table.Td>
                    {c.name} {c.enabled === false && <Badge size="xs" color="gray">{t("off")}</Badge>}
                  </Table.Td>
                  <Table.Td>{t(TYPES.find((x) => x.value === c.type)?.label ?? c.type)}</Table.Td>
                  <Table.Td>
                    <Group gap={4} justify="flex-end">
                      {modify && (
                        <Button size="compact-xs" variant="subtle" loading={test.isPending && test.variables === c.name} onClick={() => test.mutate(c.name)}>
                          {t("Send test")}
                        </Button>
                      )}
                      <Button size="compact-xs" variant="light" onClick={() => setEditing(c)}>
                        {t("Edit")}
                      </Button>
                      {modify && (
                        <Button size="compact-xs" variant="subtle" color="red" onClick={() => confirmDelete(c.name, () => removeChannel(c.name))}>
                          {t("Delete")}
                        </Button>
                      )}
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>
      <Card withBorder>
        <Title order={5}>{t("Server messages")}</Title>
        <Text size="sm" c="dimmed" mb="sm">
          {t("A notification is sent when one of these appears among the server's messages (checked every minute).")}
        </Text>
        <Table>
          <Table.Tbody>
            {EVENTS.map(([code, label]) => (
              <Table.Tr key={code}>
                <Table.Td>
                  <Switch label={t(label)} description={<Code>{code}</Code>} disabled={!modify} checked={events[code]?.enabled ?? false} onChange={(e) => setEvent(code, { enabled: e.currentTarget.checked })} />
                </Table.Td>
                <Table.Td w={300}>
                  <MultiSelect aria-label={t("Channels for {{event}}", { event: code })} placeholder={(events[code]?.channels ?? []).length ? undefined : t("All enabled channels")} disabled={!modify} data={names} value={events[code]?.channels ?? []} onChange={(v) => setEvent(code, { channels: v })} clearable />
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        {modify && (
          <Group justify="flex-end" mt="md">
            <Button onClick={() => void onSave({ notifications: { events: eventsPatch() } }).catch(() => undefined)}>{t("Save")}</Button>
          </Group>
        )}
      </Card>
      <Card withBorder>
        <Title order={5}>{t("DHCP lease notifications")}</Title>
        <Text size="sm" c="dimmed" mb="sm">
          {t("Each DHCP scope chooses whether to notify about new leases or new devices. The message:")}
        </Text>
        <Stack>
          <TextInput label={t("Title")} placeholder={DEFAULT_TITLE} disabled={!modify} value={title} onChange={(e) => setTitle(e.currentTarget.value)} />
          <Textarea label={t("Message")} placeholder={DEFAULT_BODY} autosize minRows={3} disabled={!modify} value={body} onChange={(e) => setBody(e.currentTarget.value)} />
          <Text size="xs" c="dimmed">
            {t("Fields:")} <Code>{TEMPLATE_FIELDS}</Code>. {t("Empty: the default.")}
          </Text>
        </Stack>
        {modify && (
          <Group justify="flex-end" mt="md">
            <Button onClick={() => void onSave({ notifications: { templates: { dhcp_title: title.trim() ? title : null, dhcp_body: body.trim() ? body : null } } }).catch(() => undefined)}>{t("Save")}</Button>
          </Group>
        )}
      </Card>
      <Modal opened={editing !== undefined} onClose={() => setEditing(undefined)} size="lg" title={editing ? t("Edit channel {{name}}", { name: editing.name }) : t("Add a channel")}>
        {editing !== undefined && (
          <ChannelEditor
            key={editing?.name ?? "new"}
            initial={editing}
            names={names}
            modify={modify}
            onClose={() => setEditing(undefined)}
            onSave={(c) => saveChannels(editing ? channels.map((x) => (x.name === editing.name ? c : x)) : [...channels, c])}
          />
        )}
      </Modal>
    </Stack>
  );
}
