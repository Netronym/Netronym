import { Alert, Anchor, Button, SegmentedControl, Stack, Text, TextInput, Textarea } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { hasComments } from "../../components/jsonc";
import { CODECS, type Codec } from "./recordkinds/codec";
import { FORMS, type FormProps, type Suggestions } from "./recordkinds/forms";
import { kindById, kindOf, kindOfRecord, type RecordKind } from "./recordkinds/registry";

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
  /** Form mode: the kind's class path. */
  classPath: string | null;
  form: unknown;
  /** Raw mode. */
  app: string;
  cls: string;
  data: string;
}

type Initial = { appName?: string; classPath?: string; data?: string };

function initialState(kind: RecordKind | undefined, initial?: Initial): State {
  const raw: State = { mode: "raw", classPath: null, form: null, app: initial?.appName ?? "", cls: initial?.classPath ?? "", data: initial?.data ?? "" };
  if (!kind) return raw;
  const empty = (CODECS[kind.form] as Codec<unknown>).empty();
  if (initial && kindOfRecord(initial.appName, initial.classPath)?.id === kind.id) {
    const form = CODECS[kind.form].parse(initial.data ?? "");
    return form === null ? raw : { ...raw, mode: "form", classPath: kind.classPath, form };
  }
  return { mode: "form", classPath: kind.classPath, form: empty, app: kind.app, cls: kind.classPath, data: "" };
}

function rdataOf(s: State): string {
  if (s.mode === "raw") return s.app && s.cls ? appRdata(s.app, s.cls, s.data) : "";
  const kind = kindOf(s.classPath);
  return kind ? appRdata(kind.app, kind.classPath, (CODECS[kind.form] as Codec<unknown>).serialize(s.form)) : "";
}

const SETTINGS_LINKS: Record<string, { to: string; label: string }> = {
  health_checks: { to: "/settings?tab=health-checks", label: "Settings → Health checks" },
  geoip: { to: "/settings?tab=geoip", label: "Settings → GeoIP" },
  dnsbl: { to: "/zones?tab=dnsbl", label: "Zones → DNSBL lists" },
};

/**
 * The data of an APP record: a form for a known kind (`kind` is its id), the raw data for a
 * record of an app and class this build lacks (or one typed as APP by hand). Reports the record
 * data through `onChange`.
 */
export function KindRecordFields({ kind: kindId, initial, onChange }: { kind: string | null; initial?: Initial; onChange: (rdata: string) => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const kinds = useQuery({ queryKey: ["record-kinds"], queryFn: () => unwrap(api.GET("/record-kinds")), enabled: can("zones") });
  const [state, setState] = useState<State>(() => initialState(kindById(kindId), initial));
  const [notice, setNotice] = useState<string | null>(null);
  const commit = (next: State) => {
    setState(next);
    onChange(rdataOf(next));
  };
  // A new record starts with the kind's empty data (a kind without settings is complete as it is).
  useEffect(() => {
    if (!initial) onChange(rdataOf(state));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const suggestions = useMemo<Suggestions>(() => {
    const sg = kinds.data?.suggestions;
    return {
      loaded: sg !== undefined,
      healthChecks: (sg?.health_checks ?? []).map((c) => ({ name: c.name, type: c.type })),
      blockLists: sg?.dnsbl_lists ?? [],
      countryGroups: sg?.geo_country_groups ?? [],
      continentGroups: sg?.geo_continent_groups ?? [],
    };
  }, [kinds.data]);

  const kind = state.mode === "form" ? kindOf(state.classPath) : undefined;
  const known = kindById(kindId);
  const info = (kinds.data?.kinds ?? []).find((k) => k.class_path.toLowerCase() === (kind?.classPath ?? state.cls).toLowerCase() && k.technitium_app.toLowerCase() === (kind?.app ?? state.app).trim().toLowerCase());

  const toRaw = () => {
    setNotice(null);
    const k = kindOf(state.classPath);
    commit({ ...state, mode: "raw", app: k?.app ?? state.app, cls: k?.classPath ?? state.cls, data: k ? (CODECS[k.form] as Codec<unknown>).serialize(state.form) : state.data });
  };
  const toForm = () => {
    const k = kindOfRecord(state.app, state.cls);
    if (!k) {
      setNotice(t("There is no form for this app name and class."));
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
  const example = info?.template ?? undefined;

  return (
    <Stack gap="sm">
      {known && (
        <SegmentedControl
          size="xs"
          value={state.mode}
          onChange={(v) => (v === "raw" ? toRaw() : toForm())}
          data={[
            { value: "form", label: t("Form") },
            { value: "raw", label: t("Raw data") },
          ]}
        />
      )}
      {!known && (
        <Text size="sm" c="dimmed">
          {initial ? t("This is a Technitium APP record this server has no record type for: it is kept as it is and answers SERVFAIL.") : t("An APP record of any Technitium app name and class; it answers SERVFAIL unless this server has the record type.")}
        </Text>
      )}
      {notice && (
        <Text size="sm" c="yellow">
          {notice}
        </Text>
      )}
      {state.mode === "form" && initial?.data && hasComments(initial.data) && <Text size="xs" c="dimmed">{t("The data has comments; saving from the form removes them (Raw data keeps them).")}</Text>}
      {info?.error && (
        <Alert color="red">
          {t("This record type is not running: {{error}}. Its records answer SERVFAIL until it is fixed in", { error: info.error })}{" "}
          {info.settings && SETTINGS_LINKS[info.settings] && (
            <Anchor component={Link} to={SETTINGS_LINKS[info.settings].to}>
              {t(SETTINGS_LINKS[info.settings].label)}
            </Anchor>
          )}
        </Alert>
      )}
      {state.mode === "form" && kind && Form && <Form value={state.form} onChange={(form) => commit({ ...state, form })} kind={kind} suggestions={suggestions} />}
      {state.mode === "raw" && (
        <>
          <Stack gap="xs">
            <TextInput label={t("Technitium app name")} value={state.app} onChange={(e) => commit({ ...state, app: e.currentTarget.value })} />
            <TextInput label={t("Technitium class")} value={state.cls} onChange={(e) => commit({ ...state, cls: e.currentTarget.value })} />
          </Stack>
          <Textarea label={t("Record data")} description={t("Passed as it is (usually JSON)")} autosize minRows={3} styles={{ input: { fontFamily: "monospace" } }} value={state.data} onChange={(e) => commit({ ...state, data: e.currentTarget.value })} />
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
