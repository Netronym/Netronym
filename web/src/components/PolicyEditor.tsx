// Edits a filtering policy (global, a group's or a client's). Every setting may be left to
// inherit ("default"), which keeps the TOML file small and the levels meaningful.
import { Alert, Anchor, Button, Checkbox, CloseButton, Collapse, Divider, Group, NumberInput, SegmentedControl, Select, Stack, Switch, Text, Textarea, TextInput } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { FilterListPicker } from "./FilterListPicker";
import { ServicePicker } from "./ServicePicker";
import { cleanList, ListInput } from "./ListInput";
import { blockingModeName } from "./util";
import { ForwarderQuickSelect } from "./ForwarderQuickSelect";
import { additive, inherited, type Level } from "./inherit";

export type Policy = Schemas["Policy"];

/** What an inheriting setting gets, greyed out. */
function InheritedHint({ text }: { text: string }) {
  return (
    <Text size="xs" c="dimmed" fs="italic" data-testid="inherited">
      ↳ {text}
    </Text>
  );
}

/** At the global level: a setting kept on its own page, summarized with a link there. */
function ElsewhereLine({ label, summary, to, page }: { label: string; summary: string; to: string; page: string }) {
  const { t } = useTranslation();
  return (
    <Group justify="space-between" wrap="nowrap">
      <div>
        <Text size="sm" fw={500}>
          {label}
        </Text>
        <Text size="xs" c="dimmed">
          {summary}
        </Text>
      </div>
      <Anchor component={Link} to={to} size="sm">
        {t("Edit on {{page}}", { page })}
      </Anchor>
    </Group>
  );
}

/**
 * A three-way switch: inherit, on, off. At the global level (`inherits` false) there is nothing
 * to inherit: on or off, with unset meaning the default (on), which is saved as unset.
 */
function Tri({
  label,
  description,
  value,
  onChange,
  inherits = true,
  hint,
}: {
  label: string;
  description?: string;
  value?: boolean | null;
  onChange: (v: boolean | null) => void;
  inherits?: boolean;
  /** What inheriting gives, shown while the setting inherits. */
  hint?: string;
}) {
  const { t } = useTranslation();
  return (
    <Group justify="space-between" wrap="nowrap" align="flex-start">
      <div>
        <Text size="sm" fw={500}>
          {label}
        </Text>
        {description && (
          <Text size="xs" c="dimmed">
            {description}
          </Text>
        )}
        {inherits && value == null && hint && <InheritedHint text={hint} />}
      </div>
      <SegmentedControl
        size="xs"
        value={value == null ? (inherits ? "inherit" : "on") : value ? "on" : "off"}
        onChange={(v) => onChange(v === "inherit" || (!inherits && v === "on") ? null : v === "on")}
        data={[
          ...(inherits ? [{ value: "inherit", label: t("Inherit") }] : []),
          { value: "on", label: inherits ? t("On") : t("On (default)") },
          { value: "off", label: t("Off") },
        ]}
      />
    </Group>
  );
}

/** An optional feature set at this level: inherit, on (with its settings) or off. */
function FeatureMode<T extends { enabled?: boolean }>({
  label,
  description,
  value,
  inherits,
  defaults,
  onChange,
  children,
  hint,
}: {
  label: string;
  description: string;
  value?: T | null;
  inherits: boolean;
  defaults: T;
  hint?: string;
  onChange: (v: T | null) => void;
  children: (v: T, set: (patch: Partial<T>) => void) => React.ReactNode;
}) {
  const { t } = useTranslation();
  const state = value == null ? (inherits ? "inherit" : "off") : value.enabled === false ? "off" : "on";
  return (
    <Stack gap="xs">
      <Group justify="space-between" wrap="nowrap" align="flex-start">
        <div>
          <Text size="sm" fw={500}>
            {label}
          </Text>
          <Text size="xs" c="dimmed">
            {description}
          </Text>
          {inherits && value == null && hint && <InheritedHint text={hint} />}
        </div>
        <SegmentedControl
          size="xs"
          aria-label={label}
          value={state}
          onChange={(v) => onChange(v === "inherit" ? null : v === "on" ? { ...defaults, ...(value ?? {}), enabled: true } : inherits ? { ...defaults, ...(value ?? {}), enabled: false } : null)}
          data={[...(inherits ? [{ value: "inherit", label: t("Inherit") }] : []), { value: "on", label: t("On") }, { value: "off", label: t("Off") }]}
        />
      </Group>
      {value != null && value.enabled !== false && children(value, (patch) => onChange({ ...value, ...patch }))}
    </Stack>
  );
}

const DNS64_DEFAULTS: Schemas["Dns64Config"] = { enabled: true, prefix: "64:ff9b::/96", exclude_ipv4: [], exclude_ipv6: ["::ffff:0:0/96"] };
const REBINDING_DEFAULTS: Schemas["RebindingConfig"] = {
  enabled: true,
  private_networks: ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10"],
  private_domains: ["home.arpa", "internal"],
};
const AAAA_DEFAULTS: Schemas["FilterAaaaConfig"] = { enabled: true, ttl: 30, bypass_local_zones: false, bypass_domains: [], filter_domains: [] };
const NX_DEFAULTS: Schemas["NxdomainOverrideConfig"] = { enabled: true, ttl: 300, rules: [] };

/** NXDOMAIN override rules as text: one per line, the domain then its addresses. */
function rulesText(rules: Schemas["NxdomainRule"][] | undefined) {
  return (rules ?? []).map((r) => [r.domain, ...r.addresses].join(" ")).join("\n");
}

function parseRules(text: string): Schemas["NxdomainRule"][] {
  return text
    .split("\n")
    .map((l) => l.trim().split(/\s+/).filter(Boolean))
    .filter((p) => p.length > 0)
    .map(([domain, ...addresses]) => ({ domain, addresses }));
}

function NxRules({ value, onChange }: { value: Schemas["NxdomainRule"][] | undefined; onChange: (r: Schemas["NxdomainRule"][]) => void }) {
  const { t } = useTranslation();
  const [text, setText] = useState(rulesText(value));
  return (
    <Textarea
      label={t("Rules")}
      description={t("One per line: a name (example.com), its subdomains (*.example.com) or every name (*), then the addresses.")}
      placeholder="*.example.com 192.0.2.10 2001:db8::10"
      autosize
      minRows={2}
      styles={{ input: { fontFamily: "monospace" } }}
      value={text}
      onChange={(e) => {
        setText(e.currentTarget.value);
        onChange(parseRules(e.currentTarget.value));
      }}
    />
  );
}

type Schedule = Schemas["ScheduleConfig"];
const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;

/** When blocked services are not blocked: ranges per weekday ("HH:MM-HH:MM"). */
export function ScheduleEditor({ value, onChange }: { value: Schedule | null; onChange: (v: Schedule | null) => void }) {
  const { t } = useTranslation();
  const on = value != null;
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return (
    <Stack gap="xs">
      <Switch
        label={t("Allow the services on a schedule")}
        description={t("While a range covers the current time, these services are not blocked (e.g. homework time ends at 17:00)")}
        checked={on}
        onChange={(e) => onChange(e.currentTarget.checked ? { time_zone: zone } : null)}
      />
      {on && (
        <>
          <TextInput
            label={t("Time zone")}
            description={t("IANA name; empty: the server's")}
            placeholder={zone}
            value={value.time_zone ?? ""}
            onChange={(e) => onChange({ ...value, time_zone: e.currentTarget.value || null })}
          />
          {DAYS.map((d) => (
            <ListInput sort
              key={d}
              label={t(d)}
              placeholder="17:00-21:00"
              value={value[d] ?? []}
              onChange={(v) => onChange({ ...value, [d]: v.filter((r) => /^\d{1,2}:\d{2}-\d{1,2}:\d{2}$/.test(r.trim())).map((r) => r.trim()) })}
              clearable
            />
          ))}
        </>
      )}
    </Stack>
  );
}

type Rewrite = Schemas["Rewrite"];

/** DNS rewrites at this level, on top of the inherited ones. */
function RewritesEditor({ value, onChange }: { value: Rewrite[]; onChange: (v: Rewrite[]) => void }) {
  const { t } = useTranslation();
  const [domain, setDomain] = useState("");
  const [answer, setAnswer] = useState("");
  return (
    <Stack gap={4}>
      <Text size="sm" fw={500}>
        {t("DNS rewrites")}
      </Text>
      <Text size="xs" c="dimmed">
        {t("Added to the inherited ones; for a domain set here, this level decides.")}
      </Text>
      {value.map((r, i) => (
        <Group key={`${r.domain}-${i}`} gap="xs" wrap="nowrap">
          <Text size="sm" ff="monospace" style={{ flex: 1, wordBreak: "break-all" }}>
            {r.domain} → {r.answer}
          </Text>
          <Switch size="xs" aria-label={t("Enabled")} checked={r.enabled ?? true} onChange={(e) => onChange(value.map((x, j) => (j === i ? { ...x, enabled: e.currentTarget.checked } : x)))} />
          <CloseButton aria-label={t("Remove {{name}}", { name: r.domain })} onClick={() => onChange(value.filter((_, j) => j !== i))} />
        </Group>
      ))}
      <Group gap="xs" align="flex-end" wrap="nowrap">
        <TextInput size="xs" placeholder="nas.lan or *.lan" aria-label={t("Rewrite domain")} value={domain} onChange={(e) => setDomain(e.currentTarget.value)} style={{ flex: 1 }} />
        <TextInput size="xs" placeholder="192.168.1.10" aria-label={t("Rewrite answer")} value={answer} onChange={(e) => setAnswer(e.currentTarget.value)} style={{ flex: 1 }} />
        <Button
          size="xs"
          variant="light"
          disabled={!domain.trim() || !answer.trim()}
          onClick={() => {
            onChange([...value, { domain: domain.trim(), answer: answer.trim(), enabled: true }]);
            setDomain("");
            setAnswer("");
          }}
        >
          {t("Add")}
        </Button>
      </Group>
    </Stack>
  );
}

const ENGINES = ["bing", "duckduckgo", "ecosia", "google", "pixabay", "yandex", "youtube"] as const;
const ALL_ENGINES = { bing: true, duckduckgo: true, ecosia: true, google: true, pixabay: true, yandex: true, youtube: true };

/**
 * `parents` are the levels a group or client inherits from, most specific first: what each
 * inheriting setting gets is shown greyed out, with where it comes from.
 */
export function PolicyEditor({
  value,
  onChange,
  inherits = true,
  parents = [],
  parentsNote,
}: {
  value: Policy;
  onChange: (p: Policy) => void;
  inherits?: boolean;
  parents?: Level[];
  /** Shown above the settings, e.g. that a client's group depends on its network. */
  parentsNote?: string;
}) {
  const { t } = useTranslation();
  const lists = useQuery({ queryKey: ["lists"], queryFn: () => unwrap(api.GET("/filtering/lists")) });
  const [showInheritedLists, setShowInheritedLists] = useState(false);
  const [showInheritedServices, setShowInheritedServices] = useState(false);
  const from = (source?: string) => (source ? t("from {{source}}", { source }) : t("default"));
  const onOff = (v: boolean) => (v ? t("On") : t("Off"));
  /** "On (from global)" for a setting that inherits; `undefined` at the global level. */
  const hint = <K extends keyof Policy>(key: K, show: (v: NonNullable<Policy[K]> | undefined) => string) => {
    if (!inherits) return undefined;
    const got = inherited(parents, key);
    return `${show(got?.value)} (${from(got?.source)})`;
  };
  const feature = (key: "dns64" | "rebinding_protection" | "filter_aaaa" | "nxdomain_override") =>
    hint(key, (v) => onOff(v != null && (v as { enabled?: boolean }).enabled !== false));
  const enabledIds = (lists.data ?? []).filter((l) => l.enabled !== false).map((l) => l.id);
  const inheritedLists = inherited(parents, "lists");
  const inheritedListIds = inheritedLists?.value ?? enabledIds;
  const inheritedServices = inherited(parents, "blocked_services");
  const set = (patch: Partial<Policy>) => onChange({ ...value, ...patch });
  const mode = value.blocking_mode?.mode ?? (inherits ? "inherit" : "default");
  const ss = value.safe_search;

  return (
    <Stack gap="md">
      {inherits && parentsNote && (
        <Alert variant="light" color="blue">
          <Text size="sm">{parentsNote}</Text>
        </Alert>
      )}
      <Tri
        inherits={inherits}
        hint={hint("filtering", (v) => onOff(v ?? true))}
        label={t("Filtering")}
        description={t("Filter lists, custom rules, rewrites and hosts files")}
        value={value.filtering}
        onChange={(filtering) => set({ filtering })}
      />
      <Stack gap={6}>
        <SegmentedControl
          size="xs"
          value={value.lists ? "here" : "inherit"}
          onChange={(v) => set({ lists: v === "here" ? [...inheritedListIds] : null })}
          data={[
            { value: "inherit", label: inherits ? t("Inherit the filter lists") : t("Every enabled list") },
            { value: "here", label: t("Choose the filter lists") },
          ]}
          style={{ alignSelf: "flex-start" }}
        />
        {value.lists ? (
          <FilterListPicker value={value.lists} onChange={(ids) => set({ lists: ids })} />
        ) : (
          <>
            <Group gap="xs">
              <Text size="xs" c="dimmed" fs={inherits ? "italic" : undefined} data-testid={inherits ? "inherited" : undefined}>
                {inherits
                  ? `↳ ${t("{{n}} filter lists", { n: inheritedListIds.length })} (${from(inheritedLists?.source ?? (parents.length ? t("every enabled list") : undefined))})`
                  : t("Every enabled filter list applies.")}
              </Text>
              {inherits && inheritedListIds.length > 0 && (
                <Anchor component="button" type="button" size="xs" onClick={() => setShowInheritedLists((x) => !x)}>
                  {showInheritedLists ? t("Hide") : t("Show")}
                </Anchor>
              )}
            </Group>
            {inherits && (
              <Collapse expanded={showInheritedLists}>
                <FilterListPicker value={inheritedListIds} onChange={() => {}} disabled />
              </Collapse>
            )}
          </>
        )}
      </Stack>
      {!inherits ? (
        <>
          <ElsewhereLine label={t("Custom rules")} summary={t("{{n}} rules", { n: (value.rules ?? []).length })} to="/filtering/rules" page={t("Custom rules")} />
          <ElsewhereLine label={t("DNS rewrites")} summary={t("{{n}} rewrites", { n: (value.rewrites ?? []).length })} to="/filtering/rewrites" page={t("DNS rewrites")} />
        </>
      ) : (
      <>
      <Textarea
        label={t("Custom rules")}
        description={
          additive(parents, "rules").length
            ? t("One per line, in AdGuard syntax. Also applied: {{levels}}.", {
                levels: additive(parents, "rules")
                  .map((a) => t("{{n}} rules from {{source}}", { n: a.count, source: a.source }))
                  .join(", "),
              })
            : t("One per line, in AdGuard syntax; added to the inherited rules.")
        }
        autosize
        minRows={3}
        maxRows={12}
        styles={{ input: { fontFamily: "monospace" } }}
        value={(value.rules ?? []).join("\n")}
        onChange={(e) => set({ rules: e.currentTarget.value.split("\n").filter((l, i, a) => l.trim() || i < a.length - 1) })}
        onBlur={() => set({ rules: (value.rules ?? []).map((r) => r.trim()).filter(Boolean) })}
      />
      <RewritesEditor value={value.rewrites ?? []} onChange={(rewrites) => set({ rewrites })} />
      {additive(parents, "rewrites").length > 0 && (
        <InheritedHint
          text={t("Rewrites also applied (after these): {{levels}}", {
            levels: additive(parents, "rewrites")
              .map((a) => t("{{n}} from {{source}}", { n: a.count, source: a.source }))
              .join(", "),
          })}
        />
      )}
      </>
      )}
      <Divider label={t("Blocked answers")} labelPosition="left" />
      <Select
        label={t("Blocking mode")}
        data={[
          ...(inherits
            ? [{ value: "inherit", label: `${t("Inherit")}: ${hint("blocking_mode", (v) => blockingModeName(v?.mode, t))}` }]
            : []),
          { value: "default", label: t("Default (rule address or 0.0.0.0)") },
          { value: "null_ip", label: t("Null address (0.0.0.0, ::)") },
          { value: "nxdomain", label: "NXDOMAIN" },
          { value: "refused", label: "REFUSED" },
          { value: "custom_ip", label: t("Custom address") },
        ]}
        value={mode}
        onChange={(m) =>
          set({
            blocking_mode:
              !m || m === "inherit"
                ? null
                : m === "custom_ip"
                  ? { mode: "custom_ip", ipv4: null, ipv6: null }
                  : ({ mode: m } as Policy["blocking_mode"]),
          })
        }
        allowDeselect={false}
      />
      {value.blocking_mode?.mode === "custom_ip" && (
        <Group grow>
          <TextInput
            label="IPv4"
            placeholder="192.0.2.1"
            value={value.blocking_mode.ipv4 ?? ""}
            onChange={(e) => set({ blocking_mode: { ...value.blocking_mode, mode: "custom_ip", ipv4: e.currentTarget.value || null } as Policy["blocking_mode"] })}
          />
          <TextInput
            label="IPv6"
            placeholder="2001:db8::1"
            value={value.blocking_mode.ipv6 ?? ""}
            onChange={(e) => set({ blocking_mode: { ...value.blocking_mode, mode: "custom_ip", ipv6: e.currentTarget.value || null } as Policy["blocking_mode"] })}
          />
        </Group>
      )}
      <NumberInput
        label={t("TTL of blocked answers (seconds)")}
        placeholder={inherits ? `${t("Inherit")}: ${hint("blocked_response_ttl", (v) => String(v ?? 10))}` : "10"}
        min={0}
        value={value.blocked_response_ttl ?? ""}
        onChange={(v) => set({ blocked_response_ttl: v === "" ? null : Number(v) })}
      />
      <Tri inherits={inherits} hint={hint("extended_error", (v) => onOff(v ?? true))} label={t("Extended DNS Error")} description={t("Blocked answers say \"Blocked\" (RFC 8914)")} value={value.extended_error} onChange={(extended_error) => set({ extended_error })} />
      <Tri inherits={inherits} hint={hint("blocking_report", (v) => onOff(v ?? true))} label={t("Blocking report")} description={t("TXT queries for blocked names say which rule blocked them")} value={value.blocking_report} onChange={(blocking_report) => set({ blocking_report })} />
      <Divider label={t("Blocked services")} labelPosition="left" />
      {!inherits ? (
        <ElsewhereLine
          label={t("Blocked services")}
          summary={t("{{n}} services blocked", { n: value.blocked_services?.ids?.length ?? 0 })}
          to="/filtering/services"
          page={t("Blocked services")}
        />
      ) : (
        <>
      {inherits && (
        <SegmentedControl
          size="xs"
          value={value.blocked_services ? "here" : "inherit"}
          onChange={(v) => set({ blocked_services: v === "here" ? { ids: [] } : null })}
          data={[
            { value: "inherit", label: t("Inherit") },
            { value: "here", label: t("Choose here") },
          ]}
        />
      )}
      {inherits && !value.blocked_services ? (
        <>
          <Group gap="xs">
            <InheritedHint
              text={`${t("{{n}} services blocked", { n: inheritedServices?.value.ids?.length ?? 0 })} (${from(inheritedServices?.source)})`}
            />
            {(inheritedServices?.value.ids?.length ?? 0) > 0 && (
              <Anchor component="button" type="button" size="xs" onClick={() => setShowInheritedServices((x) => !x)}>
                {showInheritedServices ? t("Hide") : t("Show")}
              </Anchor>
            )}
          </Group>
          <Collapse expanded={showInheritedServices}>
            <ServicePicker value={inheritedServices?.value.ids ?? []} onChange={() => {}} disabled />
          </Collapse>
          <Text size="xs" c="dimmed">
            {t("Choose here to set their own list (it can also be empty: block none).")}
          </Text>
        </>
      ) : (
        <ServicePicker
          value={value.blocked_services?.ids ?? []}
          onChange={(ids) => set({ blocked_services: ids.length || inherits ? { ...value.blocked_services, ids } : null })}
        />
      )}
      {(value.blocked_services?.ids?.length ?? 0) > 0 && (
        <ScheduleEditor
          value={value.blocked_services?.pause ?? null}
          onChange={(pause) => set({ blocked_services: { ids: value.blocked_services?.ids ?? [], pause } })}
        />
      )}
        </>
      )}
      <Divider label={t("Safe search")} labelPosition="left" />
      {inherits && ss == null && (
        <InheritedHint
          text={`${hint("safe_search", (v) =>
            v?.enabled
              ? t("enforced: {{engines}}", { engines: ENGINES.filter((e) => v[e] !== false).join(", ") })
              : t("not enforced"),
          )}`}
        />
      )}
      <Switch
        label={inherits ? t("Set safe search here (otherwise inherited)") : t("Safe search")}
        checked={ss != null && (inherits || ss.enabled === true)}
        onChange={(e) =>
          set({
            safe_search: e.currentTarget.checked
              ? { enabled: true, bing: true, duckduckgo: true, ecosia: true, google: true, pixabay: true, yandex: true, youtube: true }
              : inherits
                ? null
                : { ...ALL_ENGINES, ...(ss ?? {}), enabled: false },
          })
        }
      />
      {ss != null && (
        <>
          {inherits && <Switch label={t("Enforce safe search")} checked={ss.enabled ?? false} onChange={(e) => set({ safe_search: { ...ss, enabled: e.currentTarget.checked } })} />}
          <Group gap="lg">
            {ENGINES.map((engine) => (
              <Checkbox
                key={engine}
                label={engine}
                disabled={!ss.enabled}
                checked={ss[engine] ?? true}
                onChange={(e) => set({ safe_search: { ...ss, [engine]: e.currentTarget.checked } })}
              />
            ))}
          </Group>
        </>
      )}
      {inherits ? (
        <>
          <Divider label={t("Upstreams")} labelPosition="left" />
          <ListInput
            label={t("Custom upstream servers")}
            description={t("Send these clients' queries to other resolvers than the server's forwarders (Settings → Resolution), e.g. a family DNS service. Empty: inherit. Add ;weight=3 or ;backup after an address (backups are used only while the others are down).")}
            value={value.upstreams ?? []}
            onChange={(v) => set({ upstreams: v.length ? v : null })}
            clearable
          />
          <ForwarderQuickSelect onPick={(p) => set({ upstreams: cleanList([...(value.upstreams ?? []), ...p.addresses], false) })} />
          {(value.upstreams?.length ?? 0) === 0 && (
            <InheritedHint text={hint("upstreams", (v) => (v?.length ? v.join(", ") : t("the server's forwarders"))) ?? ""} />
          )}
        </>
      ) : (
        (value.upstreams?.length ?? 0) > 0 && (
          <Alert color="yellow" title={t("Upstream servers set here")}>
            <Text size="sm" mb="xs">
              {t("These are used instead of the forwarders for every client without its own: {{servers}}. Set the server's upstreams under Settings → Resolution → Forwarders instead.", {
                servers: (value.upstreams ?? []).join(", "),
              })}
            </Text>
            <Button size="xs" variant="light" onClick={() => set({ upstreams: null })}>
              {t("Remove (then save)")}
            </Button>
          </Alert>
        )
      )}
      <Divider label={t("Response features")} labelPosition="left" />
      <FeatureMode
        label="DNS64"
        description={t("AAAA answers made from A records for IPv6-only clients behind NAT64 (RFC 6147)")}
        value={value.dns64}
        hint={feature("dns64")}
        inherits={inherits}
        defaults={DNS64_DEFAULTS}
        onChange={(dns64) => set({ dns64 })}
      >
        {(v, up) => (
          <>
            <TextInput label={t("NAT64 prefix")} placeholder="64:ff9b::/96" value={v.prefix ?? ""} onChange={(e) => up({ prefix: e.currentTarget.value })} />
            <ListInput sort label={t("IPv4 addresses never mapped")} value={v.exclude_ipv4 ?? []} onChange={(exclude_ipv4) => up({ exclude_ipv4 })} />
            <ListInput sort label={t("AAAA answers treated as missing")} value={v.exclude_ipv6 ?? []} onChange={(exclude_ipv6) => up({ exclude_ipv6 })} />
          </>
        )}
      </FeatureMode>
      <FeatureMode
        label={t("Rebinding protection")}
        description={t("Private addresses are removed from answers resolved on the internet")}
        value={value.rebinding_protection}
        hint={feature("rebinding_protection")}
        inherits={inherits}
        defaults={REBINDING_DEFAULTS}
        onChange={(rebinding_protection) => set({ rebinding_protection })}
      >
        {(v, up) => (
          <>
            <ListInput sort label={t("Private networks")} value={v.private_networks ?? []} onChange={(private_networks) => up({ private_networks })} />
            <ListInput sort label={t("Domains allowed private addresses")} value={v.private_domains ?? []} onChange={(private_domains) => up({ private_domains })} />
          </>
        )}
      </FeatureMode>
      <FeatureMode
        label={t("AAAA filtering")}
        description={t("AAAA queries get an empty answer when the name has A records, so clients use IPv4")}
        value={value.filter_aaaa}
        hint={feature("filter_aaaa")}
        inherits={inherits}
        defaults={AAAA_DEFAULTS}
        onChange={(filter_aaaa) => set({ filter_aaaa })}
      >
        {(v, up) => (
          <>
            <NumberInput label={t("TTL of the empty answer (seconds)")} min={0} value={v.ttl ?? 30} onChange={(n) => up({ ttl: Number(n) || 0 })} />
            <Switch label={t("Leave hosted zones alone")} checked={v.bypass_local_zones ?? false} onChange={(e) => up({ bypass_local_zones: e.currentTarget.checked })} />
            <ListInput sort label={t("Domains never filtered")} value={v.bypass_domains ?? []} onChange={(bypass_domains) => up({ bypass_domains })} />
            <ListInput sort label={t("Only these domains")} description={t("Empty: every domain")} value={v.filter_domains ?? []} onChange={(filter_domains) => up({ filter_domains })} />
          </>
        )}
      </FeatureMode>
      <FeatureMode
        label={t("NXDOMAIN override")}
        description={t("A and AAAA queries for names that do not exist get these addresses")}
        value={value.nxdomain_override}
        hint={feature("nxdomain_override")}
        inherits={inherits}
        defaults={NX_DEFAULTS}
        onChange={(nxdomain_override) => set({ nxdomain_override })}
      >
        {(v, up) => (
          <>
            <NumberInput label={t("TTL (seconds)")} min={0} value={v.ttl ?? 300} onChange={(n) => up({ ttl: Number(n) || 0 })} />
            <NxRules value={v.rules} onChange={(rules) => up({ rules })} />
          </>
        )}
      </FeatureMode>
      {inherits ? (
        <>
          <Divider label={t("Logging")} labelPosition="left" />
          <Tri inherits={inherits} hint={hint("query_log", (v) => onOff(v ?? true))} label={t("Query log")} description={t("Off: these clients' queries are not logged")} value={value.query_log} onChange={(query_log) => set({ query_log })} />
          <Tri inherits={inherits} hint={hint("statistics", (v) => onOff(v ?? true))} label={t("Statistics")} description={t("Off: these clients' queries are not counted")} value={value.statistics} onChange={(statistics) => set({ statistics })} />
        </>
      ) : (
        (value.query_log === false || value.statistics === false) && (
          <Alert color="yellow" title={t("Logging turned off here")}>
            <Text size="sm" mb="xs">
              {t("Queries from clients without settings of their own are not logged or counted. The query log and statistics are set under Settings → Logging.")}
            </Text>
            <Button size="xs" variant="light" onClick={() => set({ query_log: null, statistics: null })}>
              {t("Log and count them (then save)")}
            </Button>
          </Alert>
        )
      )}
    </Stack>
  );
}

/** Drops empty values so the saved policy only holds what was set. */
export function cleanPolicy(p: Policy): Policy {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    if (v == null) continue;
    if (Array.isArray(v) && v.length === 0 && (k === "rules" || k === "rewrites")) continue;
    out[k] = v;
  }
  return out as Policy;
}
