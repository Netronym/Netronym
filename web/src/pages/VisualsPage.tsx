import { Button, Group, Select, SegmentedControl, Stack, Tabs, TextInput } from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { IconDeviceTv } from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router";
import { api, unwrap } from "../api/client";
import { useAuth } from "../auth";
import { FlowCard } from "../components/visuals/FlowCard";
import { NodeSelect } from "../components/NodeSelect";
import { PageHeader } from "../components/PageHeader";
import { RhythmCard, type HeatScope } from "../components/visuals/RhythmCard";
import { TrafficCard } from "../components/visuals/TrafficCard";

type Scope = HeatScope;

function RhythmTab({ node }: { node: string }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const [scope, setScope] = useState<Scope>("network");
  const [device, setDevice] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [debounced] = useDebouncedValue(name.trim(), 400);
  const clients = useQuery({ queryKey: ["runtime-clients"], queryFn: () => unwrap(api.GET("/filtering/runtime-clients")), enabled: can("filtering") });
  const devices = useMemo(() => [...new Set((clients.data ?? []).map((r) => r.client ?? r.ip))].sort(), [clients.data]);
  return (
    <Stack>
      <Group gap="sm">
        <SegmentedControl
          size="xs"
          value={scope}
          onChange={(v) => setScope(v as Scope)}
          data={[{ value: "network", label: t("Network") }, { value: "client", label: t("Device") }, { value: "name", label: t("Name") }]}
        />
        {scope === "client" &&
          (can("filtering") ? (
            <Select size="xs" w={260} searchable clearable placeholder={t("Choose a device")} aria-label={t("Device")} data={devices} value={device} onChange={setDevice} />
          ) : (
            <TextInput size="xs" w={260} placeholder={t("Address")} aria-label={t("Device")} value={name} onChange={(e) => setName(e.currentTarget.value)} />
          ))}
        {scope === "name" && <TextInput size="xs" w={260} placeholder={t("A name, such as example.com")} aria-label={t("Name")} value={name} onChange={(e) => setName(e.currentTarget.value)} />}
        {scope === "client" && (device ?? "") && (
          <Button component={Link} to={`/devices/${encodeURIComponent(device ?? "")}`} size="compact-xs" variant="light">
            {t("Activity")}
          </Button>
        )}
      </Group>
      <RhythmCard node={node} scope={scope} scopeKey={scope === "client" && can("filtering") ? (device ?? "") : debounced} title={t("Rhythm")} />
    </Stack>
  );
}

/** The visuals: the rhythm heatmap, the query flow and the traffic map. */
export function VisualsPage() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "rhythm";
  const node = params.get("node") ?? "";
  const set = (k: string, v: string | null) =>
    setParams(
      (p) => {
        const n = new URLSearchParams(p);
        if (v) n.set(k, v);
        else n.delete(k);
        return n;
      },
      { replace: true },
    );
  return (
    <>
      <PageHeader
        title={t("Visuals")}
        description={t("When the network is active, where queries go and what it reaches.")}
        actions={
          <>
            <NodeSelect value={node} onChange={(v) => set("node", v)} />
            <Button component={Link} to={node ? `/wall?node=${encodeURIComponent(node)}` : "/wall"} size="xs" variant="light" leftSection={<IconDeviceTv size={14} />}>
              {t("Wall display")}
            </Button>
          </>
        }
      />
      <Tabs value={tab} onChange={(v) => set("tab", v === "rhythm" ? null : v)} keepMounted={false}>
        <Tabs.List mb="md">
          <Tabs.Tab value="rhythm">{t("Rhythm")}</Tabs.Tab>
          <Tabs.Tab value="flow">{t("Flow")}</Tabs.Tab>
          <Tabs.Tab value="traffic">{t("Traffic map")}</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="rhythm">
          <RhythmTab node={node} />
        </Tabs.Panel>
        <Tabs.Panel value="flow">
          <FlowCard node={node} />
        </Tabs.Panel>
        <Tabs.Panel value="traffic">
          <TrafficCard node={node} />
        </Tabs.Panel>
      </Tabs>
    </>
  );
}
