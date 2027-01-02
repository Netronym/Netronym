// How to point routers and devices at this server, with Apple configuration profiles.
import { Alert, Button, Card, Code, Group, List, SimpleGrid, Stack, Text, TextInput, Title } from "@mantine/core";
import { IconDownload } from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../api/client";
import { apiFetch, saveBlob } from "../components/download";
import { PageHeader } from "../components/PageHeader";
import { noUsableListener } from "../components/setupguide";
import { showError } from "../components/util";

function Values({ label, values }: { label: string; values: string[] }) {
  if (values.length === 0) return null;
  return (
    <div>
      <Text size="sm" fw={500}>
        {label}
      </Text>
      {values.map((v) => (
        <Code key={v} block mt={4}>
          {v}
        </Code>
      ))}
    </div>
  );
}

export function SetupGuidePage() {
  const { t } = useTranslation();
  const guide = useQuery({ queryKey: ["setup-guide"], queryFn: () => unwrap(api.GET("/setup-guide")) });
  const [clientId, setClientId] = useState("");
  const g = guide.data;
  const id = clientId.trim().toLowerCase();
  const profile = async (protocol: "doh" | "dot") => {
    const q = new URLSearchParams({ protocol });
    if (id) q.set("client_id", id);
    try {
      const r = await apiFetch(`/setup-guide/mobileconfig?${q.toString()}`);
      saveBlob(await r.blob(), `netronym-${protocol}${id ? `-${id}` : ""}.mobileconfig`);
    } catch (e) {
      showError(e);
    }
  };
  if (!g) return null;
  const dohUrl = g.doh[0] ? `${g.doh[0]}${id ? `/${id}` : ""}` : null;
  const dotName = g.dot.length > 0 ? `${id ? `${id}.` : ""}${g.server_name}` : null;
  return (
    <>
      <PageHeader title={t("Setup guide")} description={t("Point your router or devices at this server.")} />
      <Stack maw={900}>
        <Card withBorder>
          <Title order={4} mb="xs">
            {t("Plain DNS")}
          </Title>
          <Text size="sm" mb="sm">
            {t("Set these addresses as the DNS server in your router's DHCP settings (every device then uses this server), or on each device.")}
          </Text>
          {noUsableListener(g.dns) && (
            <Alert color="yellow" mb="sm" title={t("Devices cannot use these addresses")}>
              {t("Every address this server listens on is a loopback address or not on port 53. Devices on your network cannot reach it that way: change the listen setting in the configuration file.")}
            </Alert>
          )}
          <Values label={t("This host's addresses")} values={g.host_addresses} />
          {g.host_addresses.length === 0 && (
            <Text size="sm" c="dimmed" mb="xs">
              {t("This host's own addresses could not be found (in a container, for example). Use the address of the machine the server runs on.")}
            </Text>
          )}
          <Values label={t("Listening on")} values={g.dns} />
        </Card>
        {!g.encrypted ? (
          <Alert color="blue" title={t("Encrypted DNS")}>
            {t("Add a certificate under Settings → Encrypted DNS to offer DNS-over-TLS, DNS-over-HTTPS and DNS-over-QUIC.")}
          </Alert>
        ) : (
          <Card withBorder>
            <Title order={4} mb="xs">
              {t("Encrypted DNS")}
            </Title>
            <TextInput
              label={t("ClientID (optional)")}
              description={t("Identifies the device as a persistent client with that ClientID; letters, digits and hyphens")}
              placeholder="kids-tablet"
              value={clientId}
              onChange={(e) => setClientId(e.currentTarget.value)}
              maw={320}
              mb="md"
            />
            <SimpleGrid cols={{ base: 1, md: 2 }}>
              <Values label={t("DNS-over-HTTPS")} values={dohUrl ? [dohUrl] : []} />
              <Values label={t("DNS-over-TLS (Android: Private DNS)")} values={dotName ? [dotName] : []} />
              <Values label={t("DNS-over-QUIC")} values={g.doq} />
            </SimpleGrid>
            <Title order={5} mt="lg" mb="xs">
              {t("Devices")}
            </Title>
            <List size="sm" spacing={4}>
              <List.Item>{t("Android 9 and later: Settings → Network → Private DNS → the DNS-over-TLS name.")}</List.Item>
              <List.Item>{t("Windows 11: Settings → Network → DNS server assignment → Edit, then the address and the DNS-over-HTTPS URL.")}</List.Item>
              <List.Item>{t("Browsers: Firefox and Chrome take the DNS-over-HTTPS URL as a custom secure DNS provider.")}</List.Item>
              <List.Item>{t("iPhone, iPad and Mac: install a configuration profile, then turn it on under Settings → General → VPN & Device Management.")}</List.Item>
            </List>
            <Group mt="md">
              {g.doh.length > 0 && (
                <Button variant="light" leftSection={<IconDownload size={16} />} onClick={() => void profile("doh")}>
                  {t("Apple profile (DNS-over-HTTPS)")}
                </Button>
              )}
              {g.dot.length > 0 && (
                <Button variant="light" leftSection={<IconDownload size={16} />} onClick={() => void profile("dot")}>
                  {t("Apple profile (DNS-over-TLS)")}
                </Button>
              )}
            </Group>
            <Text size="xs" c="dimmed" mt="sm">
              {t("Devices that support Discovery of Designated Resolvers (RFC 9462) find these settings by themselves when they use this server's plain address.")}
            </Text>
          </Card>
        )}
      </Stack>
    </>
  );
}
