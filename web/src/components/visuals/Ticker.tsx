import { Group, Text } from "@mantine/core";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { clientLabel } from "../clientlabel";
import { useLiveQueryLog } from "../live";
import { TICKER_CAP, pushTicker } from "./wall";

const time = (ms: number) => new Date(ms).toLocaleTimeString([], { hour12: false });

/** This node's newest queries in one line, as the query log stream delivers them. */
export function Ticker({ enabled, paused }: { enabled: boolean; paused: boolean }) {
  const { t } = useTranslation();
  const live = useLiveQueryLog({ enabled, paused, filters: {}, after: null });
  const rows = useMemo(() => pushTicker([], live.rows.slice(0, TICKER_CAP).reverse()), [live.rows]);
  if (!enabled || live.enabledOnServer === false) return null;
  return (
    <Group data-testid="ticker" gap="lg" wrap="nowrap" px="md" py={6} style={{ overflow: "hidden", borderTop: "1px solid var(--mantine-color-default-border)" }} aria-label={t("Latest queries")}>
      {rows.length === 0 && (
        <Text size="sm" c="dimmed">
          {t("Waiting for queries")}
        </Text>
      )}
      {rows.map((r) => (
        <Text key={r.id} size="sm" ff="monospace" c={r.kind === "blocked" ? "red" : undefined} style={{ whiteSpace: "nowrap" }}>
          {time(r.time_ms)} {clientLabel(r)} → {r.qname} ({r.kind})
        </Text>
      ))}
    </Group>
  );
}
