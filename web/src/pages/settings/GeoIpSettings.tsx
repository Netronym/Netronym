// Settings → GeoIP: the MaxMind databases of this server and the country and continent groups
// (`[geoip]` in netronym.toml) the Geo record kinds use.
import { ActionIcon, Alert, Badge, Button, Card, Code, FileInput, Group, Select, Stack, Table, TagsInput, Text, TextInput, Title } from "@mantine/core";
import { IconArrowDown, IconArrowUp, IconPlus, IconTrash, IconUpload } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, API_BASE, ApiError, unwrap, type Schemas } from "../../api/client";
import { confirmDelete, showError, showSaved } from "../../components/util";

type Json = Record<string, unknown>;
type Status = Schemas["GeoIpStatus"];
interface Group_ {
  name: string;
  members: string[];
}

const FILES = ["GeoLite2-Country.mmdb", "GeoIP2-Country.mmdb", "GeoLite2-City.mmdb", "GeoIP2-City.mmdb", "GeoLite2-ASN.mmdb", "GeoIP2-ISP.mmdb"];

const size = (n: number) => (n >= 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} MiB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KiB` : `${n} B`);

function move<T>(list: T[], i: number, by: number): T[] {
  const out = [...list];
  const j = i + by;
  if (j < 0 || j >= out.length) return out;
  [out[i], out[j]] = [out[j], out[i]];
  return out;
}

function Databases({ modify }: { modify: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ["geoip"], queryFn: () => unwrap(api.GET("/settings/geoip")) });
  const [name, setName] = useState<string | null>(FILES[0]);
  const [file, setFile] = useState<File | null>(null);
  const done = (s: Status) => {
    qc.setQueryData(["geoip"], s);
    void qc.invalidateQueries({ queryKey: ["record-kinds"] });
    if (s.error) showError(new Error(s.error));
    else showSaved(t("The Geo record types restarted"));
  };
  const upload = useMutation({
    mutationFn: async () => {
      if (!file || !name) throw new Error(t("Choose a file"));
      const res = await fetch(`${API_BASE}/settings/geoip/files/${encodeURIComponent(name)}`, { method: "PUT", credentials: "same-origin", headers: { "Content-Type": "application/octet-stream" }, body: file });
      const body = await res.json();
      if (!res.ok) throw new ApiError(res.status, body?.error?.code ?? "error", body?.error?.message ?? res.statusText);
      return body as Status;
    },
    onSuccess: (s) => {
      setFile(null);
      done(s);
    },
    onError: showError,
  });
  const remove = useMutation({
    mutationFn: (f: string) => unwrap(api.DELETE("/settings/geoip/files/{file}", { params: { path: { file: f } } })),
    onSuccess: done,
    onError: showError,
  });
  const s = status.data;
  const badge = (label: string, ok: boolean | undefined) => (
    <Badge color={ok ? "teal" : "gray"} variant="light" data-testid={`geoip-${label.toLowerCase()}`}>
      {label}: {ok ? t("found") : t("missing")}
    </Badge>
  );
  return (
    <Card withBorder padding="lg">
      <Title order={4} mb="xs">
        {t("Databases")}
      </Title>
      <Text size="sm" c="dimmed" mb="sm">
        {t("MaxMind GeoLite2 or GeoIP2 databases. Country answers the Country and Continent kinds, City the Distance kinds, ASN or ISP adds matching by AS number. The files are this server's own: upload them on each node.")}
      </Text>
      <Group mb="sm">
        {badge("Country", s?.country)}
        {badge("City", s?.city)}
        {badge("ASN", s?.asn)}
      </Group>
      {s?.error && (
        <Alert color="red" mb="sm" data-testid="geoip-error">
          {s.error}
        </Alert>
      )}
      {(s?.files ?? []).length > 0 && (
        <Table mb="sm">
          <Table.Tbody>
            {(s?.files ?? []).map((f) => (
              <Table.Tr key={f.name}>
                <Table.Td>
                  <Code>{f.name}</Code>
                </Table.Td>
                <Table.Td>{size(f.size)}</Table.Td>
                <Table.Td>
                  {modify && (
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
      {modify && (
        <Group align="flex-end">
          <Select label={t("Database")} w={240} allowDeselect={false} data={FILES} value={name} onChange={setName} />
          <FileInput label={t("File")} placeholder="*.mmdb" w={280} leftSection={<IconUpload size={16} />} value={file} onChange={setFile} />
          <Button loading={upload.isPending} disabled={!file || !name} onClick={() => upload.mutate()}>
            {t("Upload")}
          </Button>
        </Group>
      )}
    </Card>
  );
}

function GroupsEditor({ title, help, groups, onChange, modify, placeholder }: { title: string; help: string; groups: Group_[]; onChange: (g: Group_[]) => void; modify: boolean; placeholder: string }) {
  const { t } = useTranslation();
  const names = groups.map((g) => g.name.trim().toLowerCase());
  return (
    <Card withBorder padding="lg">
      <Title order={4}>{title}</Title>
      <Text size="sm" c="dimmed" mb="sm">
        {help} {t("The first matching group wins.")}
      </Text>
      <Stack gap="xs">
        {groups.map((g, i) => (
          <Group key={i} align="flex-start" wrap="nowrap">
            <TextInput w={180} aria-label={t("Group")} placeholder="europe" disabled={!modify} value={g.name} error={g.name.trim() && names.indexOf(g.name.trim().toLowerCase()) !== i ? t("Listed twice") : undefined} onChange={(e) => onChange(groups.map((x, j) => (j === i ? { ...x, name: e.currentTarget.value } : x)))} />
            <TagsInput style={{ flex: 1 }} aria-label={t("Members of {{name}}", { name: g.name || t("the group") })} placeholder={placeholder} disabled={!modify} splitChars={[",", " "]} value={g.members} onChange={(members) => onChange(groups.map((x, j) => (j === i ? { ...x, members: members.map((m) => m.toUpperCase()) } : x)))} />
            {modify && (
              <Group gap={0} wrap="nowrap">
                <ActionIcon variant="subtle" aria-label={t("Move {{what}} up", { what: g.name || t("the group") })} disabled={i === 0} onClick={() => onChange(move(groups, i, -1))}>
                  <IconArrowUp size={16} />
                </ActionIcon>
                <ActionIcon variant="subtle" aria-label={t("Move {{what}} down", { what: g.name || t("the group") })} disabled={i === groups.length - 1} onClick={() => onChange(move(groups, i, 1))}>
                  <IconArrowDown size={16} />
                </ActionIcon>
                <ActionIcon variant="subtle" color="red" aria-label={t("Remove group {{name}}", { name: g.name })} onClick={() => onChange(groups.filter((_, j) => j !== i))}>
                  <IconTrash size={16} />
                </ActionIcon>
              </Group>
            )}
          </Group>
        ))}
        {modify && (
          <Group>
            <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => onChange([...groups, { name: "", members: [] }])}>
              {t("Add a group")}
            </Button>
          </Group>
        )}
      </Stack>
    </Card>
  );
}

export function GeoIpSettings({ settings, modify, onSave }: { settings: Json; modify: boolean; onSave: (patch: Json) => Promise<unknown> }) {
  const { t } = useTranslation();
  const g = (settings.geoip ?? {}) as { country_group?: Group_[]; continent_group?: Group_[] };
  const [country, setCountry] = useState<Group_[]>(() => (g.country_group ?? []).map((x) => ({ name: x.name, members: x.members ?? [] })));
  const [continent, setContinent] = useState<Group_[]>(() => (g.continent_group ?? []).map((x) => ({ name: x.name, members: x.members ?? [] })));
  const [saving, setSaving] = useState(false);
  const bad = (list: Group_[]) => list.some((x, i) => !x.name.trim() || x.members.length === 0 || list.findIndex((y) => y.name.trim().toLowerCase() === x.name.trim().toLowerCase()) !== i);
  const clean = (list: Group_[]) => (list.length ? list.map((x) => ({ name: x.name.trim(), members: x.members })) : null);
  const save = () => {
    setSaving(true);
    onSave({ geoip: { country_group: clean(country), continent_group: clean(continent) } })
      .then(() => void 0)
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };
  return (
    <Stack maw={1000}>
      <Databases modify={modify} />
      <GroupsEditor
        title={t("Country groups")}
        help={t("Groups of country codes (two letters) and AS numbers; a Geo country record's row can name a group.")}
        groups={country}
        onChange={setCountry}
        modify={modify}
        placeholder="FR, DE, AS1234"
      />
      <GroupsEditor
        title={t("Continent groups")}
        help={t("Groups of continent codes (AF AN AS EU NA OC SA) and AS numbers; a Geo continent record's row can name a group.")}
        groups={continent}
        onChange={setContinent}
        modify={modify}
        placeholder="EU, AS1234"
      />
      {modify && (
        <Group>
          <Button loading={saving} disabled={bad(country) || bad(continent)} onClick={save}>
            {t("Save the groups")}
          </Button>
        </Group>
      )}
    </Stack>
  );
}
