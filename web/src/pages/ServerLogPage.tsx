// The server's log files ([log] dir): pick a day, read its end, download or delete it.
import { ActionIcon, Alert, Button, Card, Code, Group, NumberInput, ScrollArea, Select, Text, Tooltip } from "@mantine/core";
import { IconDownload, IconLifebuoy, IconRefresh, IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../api/client";
import { useAuth } from "../auth";
import { apiFetch, saveBlob } from "../components/download";
import { PageHeader } from "../components/PageHeader";
import { confirmDelete, showError, showSaved } from "../components/util";

function size(n: number) {
  return n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.ceil(n / 1024)} KB`;
}

export function ServerLogPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const files = useQuery({ queryKey: ["logs"], queryFn: () => unwrap(api.GET("/logs")) });
  const [name, setName] = useState<string | null>(null);
  const [lines, setLines] = useState(500);
  useEffect(() => {
    if (!name && files.data?.files.length) setName(files.data.files[0].name);
  }, [files.data, name]);
  const text = useQuery({
    queryKey: ["log", name, lines],
    queryFn: () => apiFetch(`/logs/${encodeURIComponent(name!)}?lines=${lines}`).then((r) => r.text()),
    enabled: !!name,
  });
  const remove = useMutation({
    mutationFn: (n: string) => unwrap(api.DELETE("/logs/{name}", { params: { path: { name: n } } })),
    onSuccess: () => {
      setName(null);
      void qc.invalidateQueries({ queryKey: ["logs"] });
    },
    onError: showError,
  });
  const removeAll = useMutation({
    mutationFn: () => unwrap(api.DELETE("/logs")),
    onSuccess: (r) => {
      setName(null);
      void qc.invalidateQueries({ queryKey: ["logs"] });
      void qc.invalidateQueries({ queryKey: ["log"] });
      showSaved(t("{{n}} files deleted; today's was emptied", { n: r.deleted }));
    },
    onError: showError,
  });
  const download = () =>
    apiFetch(`/logs/${encodeURIComponent(name!)}?download=true`)
      .then((r) => r.blob())
      .then((b) => saveBlob(b, name!))
      .catch(showError);
  const support = () =>
    apiFetch("/system/diagnose?logs=true")
      .then((r) => r.blob())
      .then((b) => saveBlob(b, "netronym-support-report.txt"))
      .catch(showError);

  return (
    <>
      <PageHeader
        title={t("Server log")}
        description={t("What the server reports: starts, changes, warnings and errors.")}
        actions={
          <Group gap="xs">
            {can("settings") && (
              <Tooltip label={t("Version, platform, configuration checks and the end of the log, for a bug report. Review it before sharing: it can name clients.")} multiline w={320}>
                <Button variant="default" leftSection={<IconLifebuoy size={16} />} onClick={support}>
                  {t("Support report")}
                </Button>
              </Tooltip>
            )}
            {files.data?.dir && can("logs", "delete") && (
              <Button variant="default" color="red" leftSection={<IconTrash size={16} />} loading={removeAll.isPending} onClick={() => confirmDelete(t("all log files"), () => removeAll.mutate())}>
                {t("Delete all")}
              </Button>
            )}
          </Group>
        }
      />
      {files.data && !files.data.dir && (
        <Alert color="blue" mb="md">
          {t("The log goes to standard error only (the journal under systemd). Set a server log folder in Settings → Logging to keep files here.")}
        </Alert>
      )}
      {files.data?.dir && (
        <Card withBorder>
          <Group align="flex-end" mb="sm">
            <Select
              label={t("Day")}
              data={files.data.files.map((f) => ({ value: f.name, label: `${f.name} (${size(f.size)})` }))}
              value={name}
              onChange={setName}
              allowDeselect={false}
              w={320}
            />
            <NumberInput label={t("Last lines")} value={lines} onChange={(v) => setLines(Number(v) || 500)} min={10} max={100000} step={500} w={140} />
            <Tooltip label={t("Refresh")}>
              <ActionIcon variant="default" size="lg" aria-label={t("Refresh")} onClick={() => void text.refetch()}>
                <IconRefresh size={18} />
              </ActionIcon>
            </Tooltip>
            <Button variant="light" leftSection={<IconDownload size={16} />} disabled={!name} onClick={download}>
              {t("Download")}
            </Button>
            {can("logs", "delete") && name && (
              <Button variant="subtle" color="red" leftSection={<IconTrash size={16} />} onClick={() => confirmDelete(name, () => remove.mutate(name))}>
                {t("Delete")}
              </Button>
            )}
          </Group>
          <Text size="xs" c="dimmed" mb="xs">
            <Code>{files.data.dir}</Code>
          </Text>
          <ScrollArea h={520} type="auto">
            <pre data-testid="server-log" style={{ margin: 0, fontSize: 12, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
              {text.data ?? ""}
            </pre>
          </ScrollArea>
        </Card>
      )}
    </>
  );
}
