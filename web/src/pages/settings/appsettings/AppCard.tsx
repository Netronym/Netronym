import { Alert, Badge, Button, Card, Group, SegmentedControl, Stack, Text, Textarea, Title } from "@mantine/core";
import { modals } from "@mantine/modals";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../../api/client";
import { useAuth } from "../../../auth";
import { hasComments, stripJsonComments } from "../../../components/jsonc";
import { showError, showSaved } from "../../../components/util";
import { configObject, type Obj } from "./codec";

type App = Schemas["AppInfo"];

/** What a card needs to edit one app's configuration as a form. */
export interface ConfigForm<M> {
  fromJson: (o: Obj) => M;
  toJson: (m: M) => Obj;
  /** What the app would refuse. */
  errors?: (m: M) => string[];
  /** Why the form cannot show this configuration without changing it (it is edited as raw JSON). */
  unsupported?: (o: Obj) => string | null;
  render: (m: M, set: (m: M) => void, ctx: { files: string[] }) => ReactNode;
}

function jsonError(text: string): string | null {
  if (!text.trim()) return null;
  try {
    JSON.parse(stripJsonComments(text.replace(/^\uFEFF/, "")));
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}

/** One app's card in Settings → Record types: status, configuration (form or raw JSON), files. */
export function AppCard<M>({ app, form, files, note }: { app: App; form?: ConfigForm<M>; files?: ReactNode; note?: ReactNode }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const modify = can("apps", "modify");
  const uploaded = useQuery({
    queryKey: ["app-files", app.name],
    queryFn: () => unwrap(api.GET("/apps/{name}/files", { params: { path: { name: app.name } } })),
    enabled: !!form,
  });
  const config = useQuery({
    queryKey: ["app-config", app.name],
    queryFn: () => unwrap(api.GET("/apps/{name}/config", { params: { path: { name: app.name } } })),
    enabled: !!form && modify,
  });
  const base = config.data?.config ?? app.default_config ?? "{}";
  // `edited`: the text after raw edits; `model`: the form's values once it is edited.
  const [edited, setEdited] = useState<string | null>(null);
  const [model, setModel] = useState<M | null>(null);
  const [rawMode, setRawMode] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const current = edited ?? base;
  const obj = configObject(current);
  const why = form?.unsupported && obj ? form.unsupported(obj) : null;
  const raw = rawMode || obj === null || why !== null;
  const shown = form && obj ? (model ?? form.fromJson(obj)) : null;
  const text = model && form ? JSON.stringify(form.toJson(model), null, 2) : current;
  const dirty = model !== null || edited !== null;
  const problems = shown && form?.errors ? form.errors(shown) : [];

  const reset = () => {
    save.reset();
    setEdited(null);
    setModel(null);
    setNotice(null);
  };
  const refresh = async () => {
    await Promise.all([qc.invalidateQueries({ queryKey: ["apps"] }), qc.invalidateQueries({ queryKey: ["app-config", app.name] })]);
  };
  const save = useMutation({
    mutationFn: () => unwrap(api.PUT("/apps/{name}/config", { params: { path: { name: app.name } }, body: { config: text } })),
    onSuccess: async () => {
      showSaved(t("Saved; the app restarted with it"));
      await refresh();
      reset();
    },
  });
  const clear = useMutation({
    mutationFn: () => unwrap(api.DELETE("/apps/{name}/config", { params: { path: { name: app.name } } })),
    onSuccess: async () => {
      showSaved(t("Back to the default settings"));
      await refresh();
      reset();
    },
    onError: showError,
  });
  const confirmReset = () =>
    modals.openConfirmModal({
      title: t("Reset {{name}} to its defaults?", { name: app.name }),
      children: <Text size="sm">{t("Deletes its configuration file; the app keeps running with its default settings. Uploaded files stay.")}</Text>,
      labels: { confirm: t("Reset to defaults"), cancel: t("Cancel") },
      confirmProps: { color: "red" },
      onConfirm: () => clear.mutate(),
    });

  const switchMode = (v: string) => {
    if (v === "raw") {
      setEdited(text);
      setModel(null);
      setRawMode(true);
      setNotice(null);
    } else if (configObject(current) === null) {
      setNotice(t("Not valid JSON: {{error}}", { error: jsonError(current) ?? "" }));
    } else if (why) {
      setNotice(t("The form cannot show this configuration: {{why}}", { why }));
    } else {
      setRawMode(false);
      setNotice(null);
    }
  };

  return (
    <Card withBorder padding="lg" data-testid={`app-${app.name}`}>
      <Group justify="space-between" align="flex-start" mb="xs" wrap="nowrap">
        <Group gap={6}>
          <Title order={4}>{app.name}</Title>
          {app.version && (
            <Text size="xs" c="dimmed">
              v{app.version}
            </Text>
          )}
          {app.error ? <Badge color="red">{t("not running")}</Badge> : <Badge color="teal">{t("running")}</Badge>}
          {form && <Badge variant="light" color={app.configured ? "blue" : "gray"}>{app.configured ? t("custom settings") : t("defaults")}</Badge>}
          {app.retired && <Badge variant="light" color="yellow">{t("retired")}</Badge>}
        </Group>
      </Group>
      <Text size="sm" c="dimmed" mb="sm">
        {app.description}
      </Text>
      {app.error && (
        <Alert color="red" mb="sm">
          {app.error}
        </Alert>
      )}
      {note && (
        <Text size="sm" mb="sm">
          {note}
        </Text>
      )}
      <Stack>
        {form && !modify && (
          <Text size="sm" c="dimmed">
            {t("The settings are shown to users who may change record types.")}
          </Text>
        )}
        {form && modify && config.isSuccess && (
          <>
            <Group justify="space-between">
              <Text fw={500} size="sm">
                {t("Settings")}
              </Text>
              <SegmentedControl size="xs" value={raw ? "raw" : "form"} onChange={switchMode} data={[{ value: "form", label: t("Form") }, { value: "raw", label: t("Raw JSON") }]} />
            </Group>
            {why && (
              <Text size="xs" c="yellow">
                {t("The form cannot show this configuration without changing it ({{why}}); edit it as raw JSON.", { why })}
              </Text>
            )}
            {notice && (
              <Text size="xs" c="yellow">
                {notice}
              </Text>
            )}
            {!app.configured && !dirty && (
              <Text size="xs" c="dimmed">
                {t("Running with the default settings; saving writes them as the configuration.")}
              </Text>
            )}
            {!raw && config.data?.config && hasComments(config.data.config) && (
              <Text size="xs" c="dimmed">
                {t("The configuration has comments; saving from the form removes them (Raw JSON keeps them).")}
              </Text>
            )}
            {raw ? (
              <>
                <Textarea
                  aria-label={t("Configuration")}
                  autosize
                  minRows={8}
                  maxRows={24}
                  styles={{ input: { fontFamily: "monospace", fontSize: 13 } }}
                  value={current}
                  onChange={(e) => {
                    setEdited(e.currentTarget.value);
                    setRawMode(true);
                  }}
                />
                {jsonError(current) && (
                  <Text size="xs" c="yellow">
                    {t("Not valid JSON: {{error}}", { error: jsonError(current) })}
                  </Text>
                )}
              </>
            ) : (
              shown && form && form.render(shown, setModel as (m: M) => void, { files: (uploaded.data ?? []).map((f) => f.name) })
            )}
            {save.isError && (
              <Alert color="red" title={t("Not saved")} data-testid="app-save-error">
                {(save.error as Error).message}
              </Alert>
            )}
            {problems.map((p) => (
              <Text key={p} size="xs" c="red">
                {p}
              </Text>
            ))}
            <Group justify="flex-end">
              {app.configured && can("apps", "delete") && (
                <Button variant="subtle" color="red" loading={clear.isPending} onClick={confirmReset}>
                  {t("Reset to defaults")}
                </Button>
              )}
              <Button variant="default" disabled={!dirty} onClick={reset}>
                {t("Discard")}
              </Button>
              <Button disabled={!dirty || problems.length > 0 || (raw && jsonError(text) !== null)} loading={save.isPending} onClick={() => save.mutate()}>
                {t("Save")}
              </Button>
            </Group>
          </>
        )}
        {files}
      </Stack>
    </Card>
  );
}
