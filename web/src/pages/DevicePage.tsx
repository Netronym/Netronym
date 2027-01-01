import { Alert, Anchor, Badge, Group, Select, Stack, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useParams, useSearchParams } from "react-router";
import { api, unwrap } from "../api/client";
import { useAuth } from "../auth";
import { DeviceBadge } from "../components/device";
import { NodeSelect } from "../components/NodeSelect";
import { PageHeader } from "../components/PageHeader";
import { isIp, queryLogLink } from "../components/querylinks";
import { RhythmCard } from "../components/visuals/RhythmCard";
import { TimelineCard } from "../components/visuals/TimelineCard";

/** One device: its rhythm, and (from the query log) what it asked for by domain and time. */
export function DevicePage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const { client = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const node = params.get("node") ?? "";
  const runtime = useQuery({ queryKey: ["runtime-clients"], queryFn: () => unwrap(api.GET("/filtering/runtime-clients")), enabled: can("filtering") });
  const byAddress = runtime.data?.find((r) => r.ip === client);
  // A persistent client's name stands for its addresses, the most recently seen first.
  const addresses = useMemo(() => {
    if (isIp(client)) return [client];
    return (runtime.data ?? [])
      .filter((r) => r.client === client)
      .sort((a, b) => (b.last_seen_ms ?? 0) - (a.last_seen_ms ?? 0))
      .map((r) => r.ip);
  }, [client, runtime.data]);
  const [chosen, setChosen] = useState<string | null>(null);
  const address = chosen && addresses.includes(chosen) ? chosen : (addresses[0] ?? null);
  // The address as the query log shows it (anonymized when `anonymize_client_ip` is on).
  const [shown, setShown] = useState<{ address: string; client: string } | null>(null);
  const onShown = useCallback((c: string) => setShown(address ? { address, client: c } : null), [address]);
  // Until the timeline says so, the address may not be what the query log shows.
  const logClient = shown && shown.address === address ? shown.client : address ? null : client;
  const known = byAddress ?? runtime.data?.find((r) => r.ip === address);
  const rhythmKey = byAddress?.client ?? client;
  const title = known?.name?.split(".")[0] || known?.client || client;
  return (
    <>
      <PageHeader
        title={t("Activity of {{name}}", { name: title })}
        description={
          <Group gap="sm">
            {address && <Text span ff="monospace">{address}</Text>}
            {known?.client && known.client !== title && <Badge variant="filled">{known.client}</Badge>}
            {known?.group && <Badge variant="light">{known.group}</Badge>}
            {known?.device && <DeviceBadge device={known.device} />}
          </Group>
        }
        actions={
          <>
            <NodeSelect value={node} onChange={(v) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set("node", v); else n.delete("node"); return n; }, { replace: true })} />
            {can("logs") && logClient && (
              <Anchor component={Link} to={queryLogLink({ client: logClient })} size="sm">
                {t("Queries")}
              </Anchor>
            )}
          </>
        }
      />
      <Stack>
        <RhythmCard node={node} scope="client" scopeKey={rhythmKey} title={t("Rhythm")} />
        {can("logs") &&
          (address ? (
            <>
              {addresses.length > 1 && (
                <Select size="xs" w={260} label={t("Address")} allowDeselect={false} data={addresses} value={address} onChange={setChosen} />
              )}
              {node === "cluster" && <Alert color="blue">{t("The timeline is read from this node's query log.")}</Alert>}
              <TimelineCard client={address} node={node === "cluster" ? "" : node} onShown={onShown} />
            </>
          ) : (
            <Text c="dimmed">{t("No address seen for this client")}</Text>
          ))}
      </Stack>
    </>
  );
}
