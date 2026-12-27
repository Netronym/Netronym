import { ActionIcon, Alert, Badge, Button, Card, Code, FileButton, Group, Modal, SimpleGrid, Stack, Table, Text, Textarea, Title } from "@mantine/core";
import { IconTrash, IconUpload } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, API_BASE, ApiError, unwrap, type Schemas } from "../api/client";
import { useAuth } from "../auth";
import { PageHeader } from "../components/PageHeader";
import { confirmDelete, showError, showSaved } from "../components/util";

type App = Schemas["AppInfo"];

/** Files in the app's folder: MaxMind databases for the Geo apps, for instance. */
function AppFiles({ app }: { app: App }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const files = useQuery({
    queryKey: ["app-files", app.name],
    queryFn: () => unwrap(api.GET("/apps/{name}/files", { params: { path: { name: app.name } } })),
  });
  const done = (r: App) => {
    void qc.invalidateQueries({ queryKey: ["apps"] });
    void qc.invalidateQueries({ queryKey: ["app-files", app.name] });
    if (r.error) showError(new Error(r.error));
    else showSaved(t("The app restarted with the file"));
  };
  const upload = useMutation({
    mutationFn: async (f: File) => {
      const res = await fetch(`${API_BASE}/apps/${encodeURIComponent(app.name)}/files/${encodeURIComponent(f.name)}`, {
        method: "PUT",
        credentials: "same-origin",
        headers: { "Content-Type": "application/octet-stream" },
        body: f,
      });
      const body = await res.json();
      if (!res.ok) throw new ApiError(res.status, body?.error?.code ?? "error", body?.error?.message ?? res.statusText);
      return body as App;
    },
    onSuccess: done,
    onError: showError,
  });
  const remove = useMutation({
    mutationFn: (file: string) => unwrap(api.DELETE("/apps/{name}/files/{file}", { params: { path: { name: app.name, file } } })),
    onSuccess: done,
    onError: showError,
  });
  return (
    <Stack gap="xs">
      <Group justify="space-between">
        <Text fw={500} size="sm">
          {t("Files")}
        </Text>
        {can("apps", "modify") && (
          <FileButton onChange={(f) => f && upload.mutate(f)}>
            {(props) => (
              <Button size="xs" variant="light" leftSection={<IconUpload size={14} />} loading={upload.isPending} {...props}>
                {t("Upload a file")}
              </Button>
            )}
          </FileButton>
        )}
      </Group>
      {app.name.startsWith("Geo") && (
        <Text size="xs" c="dimmed">
          {app.name === "Geo Distance"
            ? t("Upload GeoLite2-City.mmdb or GeoIP2-City.mmdb from MaxMind; GeoLite2-ASN.mmdb or GeoIP2-ISP.mmdb adds ASN matching.")
            : t("Upload GeoLite2-Country.mmdb or GeoIP2-Country.mmdb from MaxMind; GeoLite2-ASN.mmdb or GeoIP2-ISP.mmdb adds ASN matching.")}
        </Text>
      )}
      {(files.data ?? []).length > 0 && (
        <Table>
          <Table.Tbody>
            {(files.data ?? []).map((f) => (
              <Table.Tr key={f.name}>
                <Table.Td>
                  <Code>{f.name}</Code>
                </Table.Td>
                <Table.Td>{(f.size / 1024 / 1024).toFixed(1)} MiB</Table.Td>
                <Table.Td>
                  {can("apps", "delete") && (
                    <ActionIcon variant="subtle" color="red" aria-label={t("Delete {{name}}", { name: f.name })} onClick={() => confirmDelete(f.name, () => remove.mutate(f.name))}>
                      <IconTrash size={16} />
                    </ActionIcon>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Stack>
  );
}

function ConfigModal({ app, onClose }: { app: App; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const [text, setText] = useState<string | null>(null);
  const config = useQuery({
    queryKey: ["app-config", app.name],
    queryFn: () => unwrap(api.GET("/apps/{name}/config", { params: { path: { name: app.name } } })),
  });
  const value = text ?? config.data?.config ?? "";
  const save = useMutation({
    mutationFn: () => unwrap(api.PUT("/apps/{name}/config", { params: { path: { name: app.name } }, body: { config: value } })),
    onSuccess: () => {
      showSaved(t("Configuration saved; the app restarted with it"));
      void qc.invalidateQueries({ queryKey: ["apps"] });
      void qc.invalidateQueries({ queryKey: ["app-config", app.name] });
      onClose();
    },
    onError: showError,
  });
  let jsonError: string | null = null;
  if (value.trim()) {
    try {
      JSON.parse(value);
    } catch (e) {
      jsonError = (e as Error).message;
    }
  }
  return (
    <Modal opened onClose={onClose} title={t("{{name}} configuration", { name: app.name })} size="xl">
      <Stack>
        <Text size="sm" c="dimmed">
          {t("The app's configuration (usually JSON). If the app does not start with the new configuration, nothing changes.")}
        </Text>
        <Textarea
          aria-label={t("Configuration")}
          autosize
          minRows={12}
          maxRows={28}
          styles={{ input: { fontFamily: "monospace", fontSize: 13 } }}
          value={value}
          onChange={(e) => setText(e.currentTarget.value)}
          readOnly={!can("apps", "modify")}
        />
        <AppFiles app={app} />
        {jsonError && (
          <Text size="xs" c="yellow">
            {t("Not valid JSON: {{error}}", { error: jsonError })}
          </Text>
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t("Close")}
          </Button>
          {can("apps", "modify") && (
            <Button onClick={() => save.mutate()} loading={save.isPending}>
              {t("Save")}
            </Button>
          )}
        </Group>
      </Stack>
    </Modal>
  );
}

export function AppsPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => unwrap(api.GET("/apps")) });
  const [configuring, setConfiguring] = useState<App | null>(null);
  const install = useMutation({
    mutationFn: (name: string) => unwrap(api.PUT("/apps/{name}", { params: { path: { name } } })),
    onSuccess: (a) => {
      showSaved(t("{{name}} installed", { name: a.name }));
      void qc.invalidateQueries({ queryKey: ["apps"] });
    },
    onError: showError,
  });
  const uninstall = useMutation({
    mutationFn: (name: string) => unwrap(api.DELETE("/apps/{name}", { params: { path: { name } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["apps"] }),
    onError: showError,
  });
  const kindLabel: Record<string, string> = {
    app_record: t("APP records"),
    authoritative: t("answers queries"),
    request_controller: t("drops requests"),
    blocking: t("blocking"),
    post_processor: t("changes responses"),
    query_logger: t("query logging"),
  };
  return (
    <>
      <PageHeader
        title={t("Apps")}
        description={t("DNS apps built into Netronym. Add an APP record in a zone to have an app answer for that name.")}
      />
      <SimpleGrid cols={{ base: 1, md: 2 }}>
        {(apps.data ?? []).map((a) => (
          <Card key={a.name} withBorder padding="lg" data-testid={`app-${a.name}`}>
            <Group justify="space-between" align="flex-start" mb="xs" wrap="nowrap">
              <Stack gap={2}>
                <Group gap={6}>
                  <Title order={4}>{a.name}</Title>
                  {a.installed && !a.error && <Badge color="teal">{t("installed")}</Badge>}
                  {a.error && <Badge color="red">{t("not running")}</Badge>}
                  {a.version && (
                    <Text size="xs" c="dimmed">
                      v{a.version}
                    </Text>
                  )}
                </Group>
                <Group gap={4}>
                  {[...new Set(a.classes.flatMap((c) => c.kinds))].map((k) => (
                    <Badge key={k} size="xs" variant="light">
                      {kindLabel[k] ?? k}
                    </Badge>
                  ))}
                </Group>
              </Stack>
              <Group gap={4} wrap="nowrap">
                {a.installed && a.available && (
                  <Button size="xs" variant="light" onClick={() => setConfiguring(a)}>
                    {t("Configure")}
                  </Button>
                )}
                {!a.installed && can("apps", "modify") && (
                  <Button size="xs" onClick={() => install.mutate(a.name)} loading={install.isPending && install.variables === a.name}>
                    {t("Install")}
                  </Button>
                )}
                {a.installed && can("apps", "delete") && (
                  <Button size="xs" variant="subtle" color="red" onClick={() => confirmDelete(a.name, () => uninstall.mutate(a.name))}>
                    {t("Uninstall")}
                  </Button>
                )}
              </Group>
            </Group>
            <Text size="sm" c="dimmed">
              {a.description}
            </Text>
            {a.error && (
              <Alert color="red" mt="sm">
                {a.error}
              </Alert>
            )}
            {a.classes.some((c) => c.kinds.includes("app_record")) && (
              <Text size="xs" c="dimmed" mt="sm">
                {t("APP record classes:")} {a.classes.filter((c) => c.kinds.includes("app_record")).map((c) => <Code key={c.class_path}>{c.class_path}</Code>)}
              </Text>
            )}
          </Card>
        ))}
      </SimpleGrid>
      {configuring && <ConfigModal app={configuring} onClose={() => setConfiguring(null)} />}
    </>
  );
}
