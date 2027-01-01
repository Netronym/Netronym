// What the visual cards share: the frame, the motion setting and number formats.
import { Alert, Card, Group, Loader, Switch, Text, Title, useComputedColorScheme } from "@mantine/core";
import { useReducedMotion } from "@mantine/hooks";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router";

/** Whether charts should not animate: the system asks for reduced motion, or the URL says `?motion=off`. */
export function useNoMotion(): boolean {
  const reduced = useReducedMotion();
  const [params] = useSearchParams();
  return reduced || params.get("motion") === "off";
}

export const num = (n: number) => n.toLocaleString();

/** The heat colours of a scale, lightest (fewest) first in the light scheme, darkest first in the dark one. */
export function heatColors(hue: "blue" | "red", scheme: "light" | "dark"): string[] {
  const shades = [1, 3, 5, 7, 9].map((s) => `${hue}.${s}`);
  return scheme === "dark" ? shades.reverse() : shades;
}

export function useHeatStyle(hue: "blue" | "red") {
  const scheme = useComputedColorScheme("light");
  return { colors: heatColors(hue, scheme), emptyColor: scheme === "dark" ? "dark.6" : "gray.1" };
}

export interface FrameProps {
  title: string;
  /** Controls next to the title. */
  controls?: ReactNode;
  loading?: boolean;
  error?: unknown;
  /** Switches between the chart and a table of the same numbers; omitted while there is nothing to show. */
  table?: { value: boolean; onChange: (v: boolean) => void } | null;
  compact?: boolean;
  /** Nodes that did not answer (cluster view). */
  unreachable?: string[];
  children: ReactNode;
}

/** A visual's card: title, controls, the "show as table" switch, loading and error states. */
export function CardFrame({ title, controls, loading, error, table, compact, unreachable, children }: FrameProps) {
  const { t } = useTranslation();
  return (
    <Card withBorder padding={compact ? "sm" : "md"} h={compact ? "100%" : undefined} style={compact ? { display: "flex", flexDirection: "column", minHeight: 0 } : undefined}>
      <Group justify="space-between" mb="xs" wrap="wrap" gap="xs">
        <Group gap="xs">
          <Title order={compact ? 3 : 5}>{title}</Title>
          {loading && <Loader size="xs" aria-label={t("Loading")} />}
        </Group>
        {!compact && (
          <Group gap="sm">
            {controls}
            {table && <Switch size="xs" label={t("Show as table")} checked={table.value} onChange={(e) => table.onChange(e.currentTarget.checked)} />}
          </Group>
        )}
      </Group>
      {!!unreachable?.length && (
        <Alert color="yellow" mb="xs">
          {t("Not included (no answer): {{nodes}}", { nodes: unreachable.join(", ") })}
        </Alert>
      )}
      {error ? <Alert color="red">{error instanceof Error ? error.message : String(error)}</Alert> : children}
    </Card>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <Text c="dimmed" size="sm" py="md">
      {children}
    </Text>
  );
}
