// Settings → Record types: the DNS apps built into Netronym (the APP record types), their
// configuration (`dnsApp.config`) and files. They always run; nothing is installed.
import { Badge, Button, Card, Group, Stack, Table, Text, Title } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { confirmDelete, showError, showSaved } from "../../components/util";
import { AppCard, type ConfigForm } from "./appsettings/AppCard";
import { AppFiles } from "./appsettings/AppFiles";
import {
  dnsblFromJson,
  dnsblToJson,
  dnsblUnsupported,
  failoverFromJson,
  failoverToJson,
  failoverUnsupported,
  geoGroupsFromJson,
  geoGroupsToJson,
  splitHorizonFromJson,
  splitHorizonToJson,
  zoneAliasErrors,
  zoneAliasFromJson,
  zoneAliasToJson,
  type DnsblForm,
  type FailoverForm,
  type GeoGroupsForm,
  type SplitHorizonForm,
  type ZoneAliasForm,
} from "./appsettings/codec";
import { DnsblSettings, FailoverSettings, GeoGroupsSettings, SplitHorizonSettings, ZoneAliasSettings } from "./appsettings/forms";

type App = Schemas["AppInfo"];

const failover: ConfigForm<FailoverForm> = { fromJson: failoverFromJson, toJson: failoverToJson, unsupported: failoverUnsupported, render: (m, set) => <FailoverSettings value={m} onChange={set} /> };
const dnsbl: ConfigForm<DnsblForm> = { fromJson: dnsblFromJson, toJson: dnsblToJson, unsupported: dnsblUnsupported, render: (m, set, ctx) => <DnsblSettings value={m} onChange={set} files={ctx.files} /> };
const geo = (continent: boolean): ConfigForm<GeoGroupsForm> => ({ fromJson: geoGroupsFromJson, toJson: geoGroupsToJson, render: (m, set) => <GeoGroupsSettings value={m} onChange={set} continent={continent} /> });
const geoCountry = geo(false);
const geoContinent = geo(true);
const zoneAlias: ConfigForm<ZoneAliasForm> = { fromJson: zoneAliasFromJson, toJson: zoneAliasToJson, errors: zoneAliasErrors, render: (m, set) => <ZoneAliasSettings value={m} onChange={set} /> };
const splitHorizon: ConfigForm<SplitHorizonForm> = { fromJson: splitHorizonFromJson, toJson: splitHorizonToJson, render: (m, set) => <SplitHorizonSettings value={m} onChange={set} /> };

/** Apps with a card of their own, in this order. */
const CARDS = ["Failover", "Geo Country", "Geo Continent", "Geo Distance", "DNS Block List (DNSBL)", "Zone Alias", "Split Horizon"];

export function RecordTypeSettings() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => unwrap(api.GET("/apps")) });
  const removeFolder = useMutation({
    mutationFn: (name: string) => unwrap(api.DELETE("/apps/{name}", { params: { path: { name } } })),
    onSuccess: () => {
      showSaved(t("Folder deleted"));
      return qc.invalidateQueries({ queryKey: ["apps"] });
    },
    onError: showError,
  });
  const all = apps.data ?? [];
  const find = (name: string): App | undefined => all.find((a) => a.name === name && a.available);
  const files = (app: App, hint: string) => <AppFiles app={app} hint={hint} />;
  const geoHint = (db: string) => t("Upload {{db}} from MaxMind; GeoLite2-ASN.mmdb or GeoIP2-ISP.mmdb adds ASN matching.", { db });
  const plain = all.filter((a) => a.available && !CARDS.includes(a.name));
  const unknown = all.filter((a) => !a.available);

  const card = (name: string) => {
    const a = find(name);
    if (!a) return null;
    switch (name) {
      case "Failover":
        return <AppCard key={name} app={a} form={failover} />;
      case "Geo Country":
        return <AppCard key={name} app={a} form={geoCountry} files={files(a, geoHint("GeoLite2-Country.mmdb or GeoIP2-Country.mmdb"))} />;
      case "Geo Continent":
        return <AppCard key={name} app={a} form={geoContinent} files={files(a, geoHint("GeoLite2-Country.mmdb or GeoIP2-Country.mmdb"))} />;
      case "Geo Distance":
        return <AppCard key={name} app={a} files={files(a, geoHint("GeoLite2-City.mmdb or GeoIP2-City.mmdb"))} />;
      case "DNS Block List (DNSBL)":
        return <AppCard key={name} app={a} form={dnsbl} files={files(a, t("Upload the block list files named in the lists"))} />;
      case "Zone Alias":
        return <AppCard key={name} app={a} form={zoneAlias} />;
      default:
        return (
          <AppCard
            key={name}
            app={a}
            form={splitHorizon}
            note={t("Retired for new records: use rewrites per group or client. Existing records keep answering.")}
          />
        );
    }
  };

  return (
    <Stack maw={1000}>
      <Text size="sm" c="dimmed">
        {t("Settings of the APP record types built into Netronym, stored in <data_dir>/apps/<name>/dnsApp.config like Technitium's, so configurations copied from Technitium work as they are. Add an APP record in a zone to use one.")}
      </Text>
      {CARDS.map(card)}
      {plain.length > 0 && (
        <Card withBorder padding="lg" data-testid="app-no-settings">
          <Title order={4} mb="xs">
            {t("Ready to use, no settings")}
          </Title>
          <Table>
            <Table.Tbody>
              {plain.map((a) => (
                <Table.Tr key={a.name}>
                  <Table.Td>{a.name}</Table.Td>
                  <Table.Td>
                    <Group gap={6}>
                      {a.error ? <Badge color="red">{t("not running")}</Badge> : <Badge color="teal">{t("running")}</Badge>}
                      {a.retired && <Badge variant="light" color="yellow">{t("retired")}</Badge>}
                    </Group>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" c="dimmed">
                      {a.description}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
      {unknown.length > 0 && (
        <Card withBorder padding="lg" data-testid="app-unknown-folders">
          <Title order={4} mb="xs">
            {t("Folders of apps not in this build")}
          </Title>
          <Text size="sm" c="dimmed" mb="xs">
            {t("These folders under <data_dir>/apps belong to apps this build does not have (from Technitium, say), or repeat an app's folder in another letter case. They do nothing, but an app's folder cannot be reset while a duplicate of it exists: delete the duplicate first.")}
          </Text>
          <Table>
            <Table.Tbody>
              {unknown.map((a) => (
                <Table.Tr key={a.name}>
                  <Table.Td>{a.name}</Table.Td>
                  <Table.Td>
                    <Text size="xs" c="dimmed">
                      {a.error}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {can("apps", "delete") && (
                      <Button size="xs" variant="subtle" color="red" onClick={() => confirmDelete(a.name, () => removeFolder.mutate(a.name))}>
                        {t("Delete folder")}
                      </Button>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
    </Stack>
  );
}
