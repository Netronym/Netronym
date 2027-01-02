import { Badge, Button, Group, Menu, Tooltip } from "@mantine/core";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { when } from "./util";

/** Minutes and their labels (put through `t()` where shown). */
export const PAUSE_CHOICES: [number, string][] = [
  [10, "10 minutes"],
  [60, "1 hour"],
  [480, "8 hours"],
  [1440, "24 hours"],
];

/** The current time in ms, refreshed every `ms` so countdowns stay right. */
export function useNow(ms = 30_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(id);
  }, [ms]);
  return now;
}

/** A span of `ms` milliseconds: "< 1 min", "25 min", "3 h 5 min", "2 d 2 h". */
export function durationLabel(ms: number, t: TFunction): string {
  const mins = Math.floor(ms / 60_000);
  if (mins < 1) return t("< 1 min");
  if (mins < 60) return t("{{n}} min", { n: mins });
  if (mins < 48 * 60) return t("{{h}} h {{m}} min", { h: Math.floor(mins / 60), m: mins % 60 });
  return t("{{d}} d {{h}} h", { d: Math.floor(mins / 1440), h: Math.floor((mins % 1440) / 60) });
}

/** The time left until `until`. */
export function timeLeft(until: string, now: number, t: TFunction): string {
  return durationLabel(Date.parse(until) - now, t);
}

/** Pause or resume one group or client, showing the time left while paused. */
export function PauseControl({
  name,
  pausedUntil,
  canModify,
  loading,
  onPause,
}: {
  name: string;
  pausedUntil?: string | null;
  canModify: boolean;
  loading?: boolean;
  onPause: (minutes: number) => void;
}) {
  const { t } = useTranslation();
  const now = useNow();
  const active = !!pausedUntil && Date.parse(pausedUntil) > now;
  if (active) {
    return (
      <Group gap={4} wrap="nowrap">
        <Tooltip label={t("Paused until {{time}}", { time: when(pausedUntil) })}>
          <Badge color="orange" variant="light" data-testid="paused">
            {t("Paused, {{left}} left", { left: timeLeft(pausedUntil, now, t) })}
          </Badge>
        </Tooltip>
        {canModify && (
          <Button size="compact-xs" variant="light" loading={loading} aria-label={t("Resume {{name}}", { name })} onClick={() => onPause(0)}>
            {t("Resume")}
          </Button>
        )}
      </Group>
    );
  }
  if (!canModify) return null;
  return (
    <Menu>
      <Menu.Target>
        <Button size="compact-xs" variant="light" color="orange" loading={loading} aria-label={t("Pause {{name}}", { name })}>
          {t("Pause")}
        </Button>
      </Menu.Target>
      <Menu.Dropdown>
        {PAUSE_CHOICES.map(([m, label]) => (
          <Menu.Item key={m} onClick={() => onPause(m)}>
            {t(label)}
          </Menu.Item>
        ))}
      </Menu.Dropdown>
    </Menu>
  );
}
