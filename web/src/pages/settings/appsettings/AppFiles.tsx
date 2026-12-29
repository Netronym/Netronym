import { ActionIcon, Button, Code, FileButton, Group, Stack, Table, Text } from "@mantine/core";
import { IconDownload, IconTrash, IconUpload } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { api, API_BASE, ApiError, unwrap, type Schemas } from "../../../api/client";
import { useAuth } from "../../../auth";
import { apiFetch, saveBlob } from "../../../components/download";
import { confirmDelete, showError, showSaved } from "../../../components/util";

type App = Schemas["AppInfo"];

const size = (n: number) => (n >= 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} MiB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KiB` : `${n} B`);

/** Files in the app's folder: MaxMind databases for the Geo apps, block lists for DNSBL. */
export function AppFiles({ app, hint }: { app: App; hint?: ReactNode }) {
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
  const download = (file: string) =>
    apiFetch(`/apps/${encodeURIComponent(app.name)}/files/${encodeURIComponent(file)}`)
      .then((r) => r.blob())
      .then((b) => saveBlob(b, file))
      .catch(showError);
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
      {hint && (
        <Text size="xs" c="dimmed">
          {hint}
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
                <Table.Td>{size(f.size)}</Table.Td>
                <Table.Td>
                  <Group gap={4} justify="flex-end" wrap="nowrap">
                    {can("apps", "modify") && (
                      <ActionIcon variant="subtle" aria-label={t("Download {{name}}", { name: f.name })} onClick={() => void download(f.name)}>
                        <IconDownload size={16} />
                      </ActionIcon>
                    )}
                    {can("apps", "delete") && (
                      <ActionIcon variant="subtle" color="red" aria-label={t("Delete {{name}}", { name: f.name })} onClick={() => confirmDelete(f.name, () => remove.mutate(f.name))}>
                        <IconTrash size={16} />
                      </ActionIcon>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Stack>
  );
}
