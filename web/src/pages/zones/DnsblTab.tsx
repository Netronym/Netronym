// Zones → DNSBL: the lists DNSBL records name and the blocklist files they read
// (`[[dnsbl.list]]` in netronym.toml and `<data_dir>/dnsbl/`, through /dnsbl).
import { ActionIcon, Autocomplete, Button, Card, Code, Group, Modal, Select, Stack, Switch, Table, Text, Textarea, TextInput, Title } from "@mantine/core";
import { IconPencil, IconPlus, IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { apiFetch } from "../../components/download";
import { confirmDelete, showError, showSaved } from "../../components/util";

type List = Schemas["DnsblList"];

const size = (n: number) => (n >= 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} MiB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KiB` : `${n} B`);

/** The list as the settings keep it: empty answers left out. */
function listJson(l: List): List {
  const out: List = { name: l.name.trim(), type: l.type, file: l.file.trim() };
  if (l.enabled === false) out.enabled = false;
  if (l.response_a?.trim()) out.response_a = l.response_a.trim();
  if (l.response_txt?.trim()) out.response_txt = l.response_txt.trim();
  return out;
}

function FileModal({ file, onClose }: { file: string | null; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [text, setText] = useState("");
  const opened = file !== null;
  useEffect(() => {
    if (file === null) return;
    setName(file);
    setText("");
    if (file) {
      apiFetch(`/dnsbl/files/${encodeURIComponent(file)}`)
        .then((r) => r.text())
        .then(setText)
        .catch(showError);
    }
  }, [file]);
  const save = useMutation({
    mutationFn: async () => {
      await apiFetch(`/dnsbl/files/${encodeURIComponent(name.trim())}`, { method: "PUT", headers: { "Content-Type": "text/plain" }, body: text });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["dnsbl"] });
      showSaved(t("File saved"));
      onClose();
    },
    onError: showError,
  });
  return (
    <Modal opened={opened} onClose={onClose} title={file ? t("Edit {{name}}", { name: file }) : t("New file")} size="lg">
      <Stack>
        {!file && <TextInput label={t("File name")} description={t("Letters, digits, '.', '_' and '-'")} placeholder="ip-blocklist.txt" value={name} onChange={(e) => setName(e.currentTarget.value)} />}
        <Textarea label={t("Entries")} autosize minRows={8} maxRows={24} styles={{ input: { fontFamily: "monospace" } }} value={text} onChange={(e) => setText(e.currentTarget.value)} />
        <Group justify="flex-end">
          <Button loading={save.isPending} disabled={!name.trim()} onClick={() => save.mutate()}>
            {t("Save")}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function DnsblTab() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const modify = can("zones", "modify");
  const data = useQuery({ queryKey: ["dnsbl"], queryFn: () => unwrap(api.GET("/dnsbl")) });
  const [rows, setRows] = useState<List[]>([]);
  const [editing, setEditing] = useState<string | null>(null);
  useEffect(() => {
    if (data.data) setRows(data.data.lists);
  }, [data.data]);
  const save = useMutation({
    mutationFn: () => unwrap(api.PUT("/dnsbl", { body: rows.map(listJson) })),
    onSuccess: (d) => {
      qc.setQueryData(["dnsbl"], d);
      void qc.invalidateQueries({ queryKey: ["record-kinds"] });
      showSaved(t("Lists saved"));
    },
    onError: showError,
  });
  const remove = useMutation({
    mutationFn: (file: string) => unwrap(api.DELETE("/dnsbl/files/{file}", { params: { path: { file } } })),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["dnsbl"] }),
    onError: showError,
  });
  const set = (i: number, p: Partial<List>) => setRows(rows.map((r, j) => (j === i ? { ...r, ...p } : r)));
  const files = data.data?.files ?? [];
  const names = rows.map((r) => r.name.trim().toLowerCase());
  const invalid = rows.some((r, i) => !r.name.trim() || !r.file.trim() || names.indexOf(r.name.trim().toLowerCase()) !== i);
  return (
    <Stack maw={1000}>
      <Text size="sm" c="dimmed">
        {t("DNSBL records name lists; a list reads a file of blocklist entries. A file has one entry per line: an address or network (address lists) or a domain (domain lists), optionally followed by the A answer and the TXT text, separated by a space, a tab or |. Lines starting with # are comments. The files are this server's own (a cluster shares the lists, not the files).")}
      </Text>
      <Card withBorder padding="sm">
        <Title order={5} mb="xs">
          {t("Lists")}
        </Title>
        <Table.ScrollContainer minWidth={820}>
          <Table verticalSpacing={4}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Name")}</Table.Th>
                <Table.Th>{t("Type")}</Table.Th>
                <Table.Th>{t("A answer")}</Table.Th>
                <Table.Th>{t("TXT answer")}</Table.Th>
                <Table.Th>{t("File")}</Table.Th>
                <Table.Th>{t("Enabled")}</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((l, i) => (
                <Table.Tr key={i}>
                  <Table.Td>
                    <TextInput aria-label={t("Name")} w={140} disabled={!modify} value={l.name} error={l.name.trim() && names.indexOf(l.name.trim().toLowerCase()) !== i ? t("Listed twice") : undefined} onChange={(e) => set(i, { name: e.currentTarget.value })} />
                  </Table.Td>
                  <Table.Td>
                    <Select aria-label={t("Type")} w={140} allowDeselect={false} disabled={!modify} data={[{ value: "ip", label: t("Address list") }, { value: "domain", label: t("Domain list") }]} value={l.type} onChange={(v) => v && set(i, { type: v as List["type"] })} />
                  </Table.Td>
                  <Table.Td>
                    <TextInput aria-label={t("A answer")} w={110} placeholder="127.0.0.2" disabled={!modify} value={l.response_a ?? ""} onChange={(e) => set(i, { response_a: e.currentTarget.value })} />
                  </Table.Td>
                  <Table.Td>
                    <TextInput aria-label={t("TXT answer")} w={200} disabled={!modify} placeholder={l.type === "ip" ? "Listed: {ip}" : "Listed: {domain}"} title={l.type === "ip" ? t("{ip} is replaced by the listed address") : t("{domain} is replaced by the listed domain")} value={l.response_txt ?? ""} onChange={(e) => set(i, { response_txt: e.currentTarget.value })} />
                  </Table.Td>
                  <Table.Td>
                    <Autocomplete aria-label={t("File")} w={170} placeholder="blocklist.txt" disabled={!modify} data={files.map((f) => f.name)} value={l.file} onChange={(v) => set(i, { file: v })} />
                  </Table.Td>
                  <Table.Td>
                    <Switch aria-label={t("Enabled")} disabled={!modify} checked={l.enabled !== false} onChange={(e) => set(i, { enabled: e.currentTarget.checked })} />
                  </Table.Td>
                  <Table.Td>
                    {modify && (
                      <ActionIcon variant="subtle" color="red" aria-label={t("Remove list {{name}}", { name: l.name })} onClick={() => setRows(rows.filter((_, j) => j !== i))}>
                        <IconTrash size={16} />
                      </ActionIcon>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
        {modify && (
          <Group mt="xs">
            <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => setRows([...rows, { name: "", type: "ip", file: "" }])}>
              {t("Add a list")}
            </Button>
            <Button size="xs" loading={save.isPending} disabled={invalid} onClick={() => save.mutate()}>
              {t("Save the lists")}
            </Button>
          </Group>
        )}
      </Card>
      <Card withBorder padding="sm">
        <Group justify="space-between" mb="xs">
          <Title order={5}>{t("Files")}</Title>
          {modify && (
            <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => setEditing("")}>
              {t("New file")}
            </Button>
          )}
        </Group>
        {files.length === 0 ? (
          <Text size="sm" c="dimmed">
            {t("No files yet.")}
          </Text>
        ) : (
          <Table verticalSpacing={4}>
            <Table.Tbody>
              {files.map((f) => (
                <Table.Tr key={f.name}>
                  <Table.Td>
                    <Code>{f.name}</Code>
                  </Table.Td>
                  <Table.Td>{size(f.size)}</Table.Td>
                  <Table.Td>
                    <Group gap={4} justify="flex-end" wrap="nowrap">
                      {modify && (
                        <ActionIcon variant="subtle" aria-label={t("Edit {{name}}", { name: f.name })} onClick={() => setEditing(f.name)}>
                          <IconPencil size={16} />
                        </ActionIcon>
                      )}
                      {can("zones", "delete") && (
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
      </Card>
      <FileModal file={editing} onClose={() => setEditing(null)} />
    </Stack>
  );
}
