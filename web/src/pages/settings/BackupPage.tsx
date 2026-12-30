import { Alert, Badge, Button, Card, Checkbox, FileInput, Group, Select, Stack, Table, Tabs, Text, Title } from "@mantine/core";
import type { Schemas } from "../../api/client";
import { IconDownload, IconFileImport, IconUpload } from "@tabler/icons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { useAuth } from "../../auth";
import { apiFetch, saveBlob } from "../../components/download";
import { PageHeader } from "../../components/PageHeader";
import { SECTIONS, SectionPicker, type Part } from "../../components/SectionPicker";
import { showError } from "../../components/util";

const ALL: Part[] = SECTIONS.map((s) => s.value);

function stagedMessage(t: TFunction, restartNeeded: boolean, s: Schemas["Staged"], what: string) {
  const parts = s.parts.join(", ");
  const message = restartNeeded
    ? t("The {{what}} is staged ({{parts}}) and is applied when netronymd next starts.", { what, parts })
    : t("Applying the {{what}} ({{parts}}); netronymd is restarting.", { what, parts });
  return [message, ...s.notes].join(" ");
}

function ExportCard({ allowed }: { allowed: boolean }) {
  const { t } = useTranslation();
  const [parts, setParts] = useState<Part[]>(ALL);
  const [lists, setLists] = useState(false);
  const [queryLog, setQueryLog] = useState(false);
  const [leases, setLeases] = useState(true);
  const [busy, setBusy] = useState(false);
  const download = async () => {
    setBusy(true);
    try {
      const q = new URLSearchParams({ filter_lists: String(lists), dhcp_leases: String(leases) });
      if (parts.length < ALL.length) q.set("parts", parts.join(","));
      if (parts.includes("history")) q.set(queryLog ? "query_log" : "statistics", "true");
      const r = await apiFetch(`/settings/backup?${q.toString()}`);
      const name = /filename="([^"]+)"/.exec(r.headers.get("content-disposition") ?? "")?.[1] ?? "netronym-backup.tar.gz";
      saveBlob(await r.blob(), name);
    } catch (e) {
      showError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card withBorder>
      <Title order={4} mb="xs">
        {t("Export a backup")}
      </Title>
      <Text size="sm" c="dimmed" mb="sm">
        {t("It contains secrets (TSIG keys, password hashes): keep it safe.")}
      </Text>
      <Stack gap="sm">
        <SectionPicker label={t("Sections")} value={parts} onChange={setParts} />
        <Stack gap={4}>
          {parts.includes("filtering") && (
            <Checkbox label={t("Include the downloaded filter lists (otherwise they are fetched again)")} checked={lists} onChange={(e) => setLists(e.currentTarget.checked)} />
          )}
          {parts.includes("dhcp") && <Checkbox label={t("Include the DHCP leases")} checked={leases} onChange={(e) => setLeases(e.currentTarget.checked)} />}
          {parts.includes("history") && (
            <Checkbox label={t("Include the query log, not only the statistics (can be large)")} checked={queryLog} onChange={(e) => setQueryLog(e.currentTarget.checked)} />
          )}
        </Stack>
        <Group justify="flex-end">
          <Button leftSection={<IconDownload size={16} />} onClick={download} loading={busy} disabled={!allowed || parts.length === 0}>
            {t("Download")}
          </Button>
        </Group>
      </Stack>
    </Card>
  );
}

function RestoreCard() {
  const { t } = useTranslation();
  const [file, setFile] = useState<File | null>(null);
  const [available, setAvailable] = useState<Part[] | null>(null);
  const [parts, setParts] = useState<Part[]>([]);
  const [keepListeners, setKeepListeners] = useState(false);
  const [restartNow, setRestartNow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [staged, setStaged] = useState<string | null>(null);
  const choose = async (f: File | null) => {
    setFile(f);
    setAvailable(null);
    setStaged(null);
    if (!f) return;
    try {
      const r = await apiFetch("/settings/backup/sections", { method: "POST", headers: { "Content-Type": "application/gzip" }, body: f });
      const body = (await r.json()) as Schemas["BackupSections"];
      setAvailable(body.available);
      setParts(body.available);
    } catch (e) {
      setFile(null);
      showError(e);
    }
  };
  const restore = async () => {
    if (!file) return;
    setBusy(true);
    try {
      const q = new URLSearchParams({ restart: String(restartNow), keep_listeners: String(keepListeners), parts: parts.join(",") });
      const r = await apiFetch(`/settings/restore?${q.toString()}`, { method: "POST", headers: { "Content-Type": "application/gzip" }, body: file });
      const body = await r.json();
      setStaged(stagedMessage(t, body.restart_needed, body.staged, t("backup from {{created}}", { created: body.staged.created })));
      setFile(null);
      setAvailable(null);
    } catch (e) {
      showError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card withBorder>
      <Title order={4} mb="xs">
        {t("Restore a backup")}
      </Title>
      <Text size="sm" c="dimmed" mb="sm">
        {t("Only the chosen sections are replaced; the rest stays as it is. Replaced files are kept with the extension .before-restore.")}
      </Text>
      {staged && (
        <Alert color="green" mb="sm">
          {staged}
        </Alert>
      )}
      <Stack>
        <FileInput label={t("Backup file")} placeholder="netronym-backup-….tar.gz" accept=".gz,application/gzip" value={file} onChange={choose} leftSection={<IconUpload size={16} />} />
        {available && (
          <>
            <SectionPicker label={t("Restore")} description={t("Sections the backup does not hold are greyed out")} value={parts} onChange={setParts} available={available} />
            <Checkbox
              label={t("Keep this server's listening addresses and ports")}
              description={t("Useful when restoring onto another machine or into a container with published ports")}
              checked={keepListeners}
              onChange={(e) => setKeepListeners(e.currentTarget.checked)}
            />
            <Checkbox label={t("Restart now to apply it")} checked={restartNow} onChange={(e) => setRestartNow(e.currentTarget.checked)} />
            <Group justify="flex-end">
              <Button color="red" disabled={parts.length === 0} loading={busy} onClick={restore}>
                {t("Restore")}
              </Button>
            </Group>
          </>
        )}
      </Stack>
    </Card>
  );
}

const SOURCES = [
  { value: "technitium", label: "Technitium DNS Server", hint: "A backup zip from Settings → Backup Settings (include everything you want to bring over).", accept: ".zip,application/zip" },
  { value: "adguard", label: "AdGuard Home", hint: "AdGuardHome.yaml, or a zip of the AdGuard Home folder (for the query log and statistics too).", accept: ".yaml,.yml,.zip" },
  { value: "pihole", label: "Pi-hole", hint: "A Teleporter archive from Settings → Teleporter (v5 .tar.gz or v6 .zip).", accept: ".zip,.gz,.tgz,.tar.gz" },
];

const LEVEL_COLORS: Record<string, string> = { mapped: "green", approximated: "yellow", skipped: "gray" };

function ImportCard() {
  const { t } = useTranslation();
  const [source, setSource] = useState("technitium");
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<Schemas["ImportResult"] | null>(null);
  const [parts, setParts] = useState<Part[]>([]);
  const [keepListeners, setKeepListeners] = useState(true);
  const [restartNow, setRestartNow] = useState(true);
  const [level, setLevel] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [staged, setStaged] = useState<string | null>(null);
  const src = SOURCES.find((s) => s.value === source) ?? SOURCES[0];
  const send = (q: URLSearchParams) =>
    apiFetch(`/settings/import?${q.toString()}`, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: file });
  const preview = async () => {
    if (!file) return;
    setBusy(true);
    setStaged(null);
    try {
      const r = await send(new URLSearchParams({ source }));
      const body = (await r.json()) as Schemas["ImportResult"];
      setResult(body);
      setParts(body.available.filter((p) => p !== "users"));
      setLevel(null);
    } catch (e) {
      showError(e);
    } finally {
      setBusy(false);
    }
  };
  const apply = async () => {
    if (!file) return;
    setBusy(true);
    try {
      const r = await send(new URLSearchParams({ source, apply: "true", parts: parts.join(","), keep_listeners: String(keepListeners), restart: String(restartNow) }));
      const body = (await r.json()) as Schemas["ImportResult"];
      if (body.staged) setStaged(stagedMessage(t, body.restart_needed, body.staged, t("import from {{source}}", { source: src.label })));
      setResult(null);
      setFile(null);
    } catch (e) {
      showError(e);
    } finally {
      setBusy(false);
    }
  };
  const notes = result?.report.notes.filter((n) => !level || n.level === level) ?? [];
  return (
    <Card withBorder>
      <Title order={4} mb="xs">
        {t("Import from another DNS server")}
      </Title>
      <Text size="sm" c="dimmed" mb="sm">
        {t("Upload the other server's backup, review what carries over, then choose the sections to bring in. The sections you leave out keep this server's settings.")}
      </Text>
      {staged && (
        <Alert color="green" mb="sm">
          {staged}
        </Alert>
      )}
      <Stack>
        <Select
          label={t("From")}
          data={SOURCES.map((s) => ({ value: s.value, label: s.label }))}
          value={source}
          allowDeselect={false}
          onChange={(v) => {
            setSource(v ?? "technitium");
            setFile(null);
            setResult(null);
          }}
        />
        <FileInput
          label={t("File")}
          description={t(src.hint)}
          accept={src.accept}
          value={file}
          onChange={(f) => {
            setFile(f);
            setResult(null);
          }}
          leftSection={<IconUpload size={16} />}
        />
        {!result && (
          <Group justify="flex-end">
            <Button leftSection={<IconFileImport size={16} />} disabled={!file} loading={busy} onClick={preview}>
              {t("Preview")}
            </Button>
          </Group>
        )}
        {result && (
          <>
            <Group gap="xs">
              {(["mapped", "approximated", "skipped"] as const).map((l) => (
                <Badge
                  key={l}
                  color={LEVEL_COLORS[l]}
                  variant={level === l ? "filled" : "light"}
                  style={{ cursor: "pointer" }}
                  onClick={() => setLevel(level === l ? null : l)}
                >
                  {t(l)}: {result.report[l]}
                </Badge>
              ))}
            </Group>
            {notes.length > 0 && (
              <Table.ScrollContainer minWidth={500} mah={300} type="native">
                <Table striped withTableBorder fz="xs">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>{t("Result")}</Table.Th>
                      <Table.Th>{t("Area")}</Table.Th>
                      <Table.Th>{t("Details")}</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {notes.map((n, i) => (
                      <Table.Tr key={i}>
                        <Table.Td>
                          <Badge size="xs" color={LEVEL_COLORS[n.level] ?? "gray"} variant="light">
                            {t(n.level)}
                          </Badge>
                        </Table.Td>
                        <Table.Td>{n.area}</Table.Td>
                        <Table.Td>{n.message}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Table.ScrollContainer>
            )}
            <SectionPicker
              label={t("Import")}
              description={t("Sections the source has nothing for are greyed out. Users are left out by default so your login keeps working.")}
              value={parts}
              onChange={setParts}
              available={result.available}
            />
            <Checkbox
              label={t("Keep this server's listening addresses and ports")}
              description={t("Recommended: the other server's ports may not be published or free here")}
              checked={keepListeners}
              onChange={(e) => setKeepListeners(e.currentTarget.checked)}
            />
            <Checkbox label={t("Restart now to apply it")} checked={restartNow} onChange={(e) => setRestartNow(e.currentTarget.checked)} />
            <Group justify="flex-end">
              <Button variant="default" onClick={() => setResult(null)}>
                {t("Cancel")}
              </Button>
              <Button color="red" disabled={parts.length === 0} loading={busy} onClick={apply}>
                {t("Import")}
              </Button>
            </Group>
          </>
        )}
      </Stack>
    </Card>
  );
}

export function BackupPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const admin = can("administration", "modify");
  return (
    <>
      <PageHeader title={t("Backup and import")} description={t("Export, restore or import settings, choosing the sections each time.")} />
      <Tabs defaultValue="backup" keepMounted={false}>
        <Tabs.List mb="md">
          <Tabs.Tab value="backup">{t("Backup and restore")}</Tabs.Tab>
          {admin && <Tabs.Tab value="import">{t("Import from another server")}</Tabs.Tab>}
        </Tabs.List>
        <Tabs.Panel value="backup">
          <Stack maw={820}>
            <ExportCard allowed={can("settings", "modify")} />
            {admin && <RestoreCard />}
          </Stack>
        </Tabs.Panel>
        {admin && (
          <Tabs.Panel value="import">
            <Stack maw={820}>
              <ImportCard />
            </Stack>
          </Tabs.Panel>
        )}
      </Tabs>
    </>
  );
}
