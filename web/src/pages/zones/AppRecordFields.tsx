import { Alert, Anchor, Button, SegmentedControl, Select, Stack, Text, TextInput, Textarea } from "@mantine/core";
import { useQueries, useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { hasComments } from "../../components/jsonc";
import { configObject } from "../settings/appsettings/codec";
import { CODECS, type Codec } from "./apprecords/codec";
import { FORMS, type FormProps, type Suggestions } from "./apprecords/forms";
import { kindOf, RECORD_KINDS, type RecordKind } from "./apprecords/registry";

/** APP record data in zone file form: "App Name" "Class.Path" base64(data) or "-". */
export function appRdata(app: string, classPath: string, data: string): string {
  const q = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  const bytes = new TextEncoder().encode(data);
  let bin = "";
  bytes.forEach((b) => (bin += String.fromCharCode(b)));
  return `${q(app)} ${q(classPath)} ${data ? btoa(bin) : "-"}`;
}

interface State {
  mode: "form" | "raw";
  /** Form mode: the kind's class path, null before one is picked. */
  classPath: string | null;
  form: unknown;
  /** Raw mode. */
  app: string;
  cls: string;
  data: string;
}

type Initial = { appName?: string; classPath?: string; data?: string };

function initialState(initial?: Initial): State {
  const raw: State = { mode: "raw", classPath: null, form: null, app: initial?.appName ?? "", cls: initial?.classPath ?? "", data: initial?.data ?? "" };
  if (!initial) return { ...raw, mode: "form" };
  const kind = kindOf(initial.classPath);
  if (!kind || kind.app.toLowerCase() !== (initial.appName ?? "").trim().toLowerCase()) return raw;
  const form = CODECS[kind.form].parse(initial.data ?? "");
  return form === null ? raw : { ...raw, mode: "form", classPath: kind.classPath, form };
}

function rdataOf(s: State): string {
  if (s.mode === "raw") return s.app && s.cls ? appRdata(s.app, s.cls, s.data) : "";
  const kind = kindOf(s.classPath);
  return kind ? appRdata(kind.app, kind.classPath, (CODECS[kind.form] as Codec<unknown>).serialize(s.form)) : "";
}

const CONFIG_APPS = ["Failover", "DNS Block List (DNSBL)", "Geo Country", "Geo Continent", "Split Horizon"];

/** A form for the APP record's data (or the raw JSON); reports the record data through `onChange`. */
export function AppRecordFields({ initial, onChange }: { initial?: Initial; onChange: (rdata: string) => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => unwrap(api.GET("/apps")), enabled: can("apps") || can("zones") });
  // The configurations only give the forms names to suggest, and need the right to change them.
  const configs = useQueries({
    queries: CONFIG_APPS.map((name) => ({
      queryKey: ["app-config", name],
      queryFn: () => unwrap(api.GET("/apps/{name}/config", { params: { path: { name } } })),
      enabled: can("apps", "modify"),
    })),
  });
  const [state, setState] = useState<State>(() => initialState(initial));
  const [notice, setNotice] = useState<string | null>(null);
  const commit = (next: State) => {
    setState(next);
    onChange(rdataOf(next));
  };

  const suggestions = useMemo<Suggestions>(() => {
    const object = (name: string) => {
      const i = CONFIG_APPS.indexOf(name);
      const text = configs[i]?.data?.config ?? (apps.data ?? []).find((a) => a.name === name)?.default_config ?? "";
      return configObject(text) ?? {};
    };
    const names = (list: unknown) => (Array.isArray(list) ? list.filter((x): x is Record<string, unknown> => typeof x === "object" && x !== null) : []);
    const keys = (o: unknown) => (typeof o === "object" && o !== null ? Object.keys(o) : []);
    const groups = (name: string) => keys(object(name).groups);
    return {
      healthChecks: names(object("Failover").healthChecks).map((c) => ({ name: String(c.name ?? ""), type: String(c.type ?? "") })),
      blockLists: names(object("DNS Block List (DNSBL)").dnsBlockLists).map((l) => String(l.name ?? "")),
      groups: [...new Set([...groups("Geo Country"), ...groups("Geo Continent")])],
      networks: keys(object("Split Horizon").networks),
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [apps.data, ...configs.map((c) => c.data)]);

  const initialKind = kindOf(initial?.classPath);
  const kind = state.mode === "form" ? kindOf(state.classPath) : undefined;
  const available = (k: RecordKind) => !apps.data || apps.data.some((a) => a.name === k.app && a.available);
  const options = RECORD_KINDS.filter((k) => available(k) && (!k.retired || k === initialKind));
  const grouped = [...new Set(options.map((k) => k.app))].map((app) => ({
    group: app,
    items: options.filter((k) => k.app === app).map((k) => ({ value: k.classPath, label: t(k.label) })),
  }));
  const appInfo = (apps.data ?? []).find((a) => a.name === (kind?.app ?? state.app));
  const replacement = t("Give groups or clients their own answers with rewrites (Filtering → Groups/Clients), and use “Add the reverse (PTR) record” on A/AAAA records.");

  const pickKind = (classPath: string | null) => {
    const k = kindOf(classPath);
    if (k) commit({ ...state, mode: "form", classPath: k.classPath, form: (CODECS[k.form] as Codec<unknown>).empty() });
  };

  const toRaw = () => {
    setNotice(null);
    const k = kindOf(state.classPath);
    commit({ ...state, mode: "raw", app: k?.app ?? state.app, cls: k?.classPath ?? state.cls, data: k ? (CODECS[k.form] as Codec<unknown>).serialize(state.form) : state.data });
  };
  const toForm = () => {
    const k = kindOf(state.cls);
    if (!k || k.app.toLowerCase() !== state.app.trim().toLowerCase()) {
      setNotice(t("There is no form for this app and class."));
      return;
    }
    const form = (CODECS[k.form] as Codec<unknown>).parse(state.data);
    if (form === null) {
      setNotice(t("This data cannot be shown in the form"));
      return;
    }
    setNotice(null);
    commit({ ...state, mode: "form", classPath: k.classPath, form });
  };

  const Form = kind ? (FORMS[kind.form] as (p: FormProps<unknown>) => React.ReactNode) : null;
  const example = (apps.data ?? []).find((a) => a.name === state.app)?.classes.find((c) => c.class_path.toLowerCase() === state.cls.toLowerCase())?.record_data_template;

  return (
    <Stack gap="sm">
      <SegmentedControl
        size="xs"
        value={state.mode}
        onChange={(v) => (v === "raw" ? toRaw() : toForm())}
        data={[
          { value: "form", label: t("Form") },
          { value: "raw", label: t("Raw JSON") },
        ]}
      />
      {notice && (
        <Text size="sm" c="yellow">
          {notice}
        </Text>
      )}
      {state.mode === "form" && (
        <>
          <Select label={t("Kind")} description={t("What the record answers with")} placeholder={t("Choose a kind")} data={grouped} value={state.classPath} onChange={pickKind} searchable allowDeselect={false} />
          {!initial && (
            <Text size="xs" c="dimmed">
              {t("Looking for Split Horizon or Auto PTR?")} {replacement}
            </Text>
          )}
          {kind?.retired && initial && (
            <Alert color="yellow" title={t("{{app}} is retired", { app: kind.app })}>
              {t("This record keeps answering. For new set-ups: {{replacement}}", { replacement })}
            </Alert>
          )}
          {initial?.data && hasComments(initial.data) && <Text size="xs" c="dimmed">{t("The data has comments; saving from the form removes them (Raw JSON keeps them).")}</Text>}
        </>
      )}
      {appInfo?.error && (
        <Alert color="red">
          {t("This record type is not running: {{error}}. Its records answer SERVFAIL until it is fixed in", { error: appInfo.error })}{" "}
          <Anchor component={Link} to="/settings?tab=record-types">
            {t("Settings → Record types")}
          </Anchor>
        </Alert>
      )}
      {state.mode === "form" && kind && Form && <Form value={state.form} onChange={(form) => commit({ ...state, form })} kind={kind} suggestions={suggestions} />}
      {state.mode === "raw" && (
        <>
          <Stack gap="xs">
            <TextInput label={t("App")} value={state.app} onChange={(e) => commit({ ...state, app: e.currentTarget.value })} />
            <TextInput label={t("Class")} value={state.cls} onChange={(e) => commit({ ...state, cls: e.currentTarget.value })} />
          </Stack>
          <Textarea label={t("Record data")} description={t("Passed to the app as it is (usually JSON)")} autosize minRows={3} styles={{ input: { fontFamily: "monospace" } }} value={state.data} onChange={(e) => commit({ ...state, data: e.currentTarget.value })} />
          {example && !state.data && (
            <div>
              <Button size="xs" variant="light" onClick={() => commit({ ...state, data: example })}>
                {t("Use the example")}
              </Button>
            </div>
          )}
        </>
      )}
    </Stack>
  );
}
