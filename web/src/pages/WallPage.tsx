import { Badge, Box, Group, SimpleGrid, Text, Title } from "@mantine/core";
import { useViewportSize } from "@mantine/hooks";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate, useSearchParams } from "react-router";
import { useAuth } from "../auth";
import { Logo } from "../components/Logo";
import { useNoMotion } from "../components/visuals/common";
import { FlowCard } from "../components/visuals/FlowCard";
import { KpiPanel } from "../components/visuals/KpiPanel";
import { RhythmCard } from "../components/visuals/RhythmCard";
import { Ticker } from "../components/visuals/Ticker";
import { TrafficCard } from "../components/visuals/TrafficCard";
import { chooseLayout, nextIndex, parseEvery, parsePanels, type Panel } from "../components/visuals/wall";

const TOP_BAR = 64;
const TICKER_BAR = 40;

function usePageHidden(): boolean {
  const [hidden, setHidden] = useState(document.hidden);
  useEffect(() => {
    const on = () => setHidden(document.hidden);
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, []);
  return hidden;
}

/** A full-screen display for a wall: the panels rotate (or all show at once on a big screen), with a ticker of the newest queries. */
export function WallPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const navigate = useNavigate();
  const noMotion = useNoMotion();
  const [params] = useSearchParams();
  const panels = useMemo(() => parsePanels(params.get("panels")), [params]);
  const every = parseEvery(params.get("every"));
  const node = params.get("node") ?? "";
  const { width, height } = useViewportSize();
  const layout = chooseLayout(width, height, params.get("layout"));
  const hidden = usePageHidden();
  const [index, setIndex] = useState(0);
  const [paused, setPaused] = useState(false);
  // Moving by hand restarts the wait for the next panel.
  const [cycle, setCycle] = useState(0);
  const [clock, setClock] = useState(() => new Date());
  const [filled, setFilled] = useState(false);
  const current = panels[index % panels.length];
  const rotating = layout === "single" && panels.length > 1 && !paused && !hidden;
  const ticker = can("logs");

  useEffect(() => {
    const previous = document.title;
    document.title = "Netronym wall";
    return () => {
      document.title = previous;
    };
  }, []);

  useEffect(() => {
    if (hidden) return;
    const id = setInterval(() => setClock(new Date()), 1000);
    return () => clearInterval(id);
  }, [hidden]);

  useEffect(() => {
    if (!rotating) return;
    const id = setTimeout(() => setIndex((i) => nextIndex(i, panels.length, 1)), every * 1000);
    return () => clearTimeout(id);
  }, [rotating, every, panels.length, index, cycle]);

  useEffect(() => {
    setFilled(false);
    if (!rotating || noMotion) return;
    const id = requestAnimationFrame(() => requestAnimationFrame(() => setFilled(true)));
    return () => cancelAnimationFrame(id);
  }, [rotating, noMotion, index, cycle]);

  useEffect(() => {
    const move = (dir: 1 | -1) => {
      setIndex((i) => nextIndex(i, panels.length, dir));
      setCycle((c) => c + 1);
    };
    const on = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLElement && /^(input|textarea|select)$/i.test(e.target.tagName)) return;
      if (e.key === " ") {
        e.preventDefault();
        setPaused((p) => !p);
        setCycle((c) => c + 1);
      } else if (e.key === "ArrowRight") move(1);
      else if (e.key === "ArrowLeft") move(-1);
      else if (e.key === "Escape") navigate("/");
      else if (e.key === "f" || e.key === "F") {
        if (document.fullscreenElement) void document.exitFullscreen();
        else void document.documentElement.requestFullscreen?.();
      }
    };
    window.addEventListener("keydown", on);
    return () => window.removeEventListener("keydown", on);
  }, [panels.length, navigate]);

  const titles: Record<Panel, string> = { map: t("Traffic map"), flow: t("Query flow"), rhythm: t("Rhythm"), kpi: t("Last hour") };
  const area = Math.max(200, height - TOP_BAR - (ticker ? TICKER_BAR : 0) - 32);
  const chart = layout === "grid" ? Math.max(160, Math.floor(area / 2) - 110) : Math.max(200, area - 110);
  const render = (p: Panel, compact: boolean): ReactNode => {
    switch (p) {
      case "map":
        return <TrafficCard node={node} compact={compact} height={chart} />;
      case "flow":
        return <FlowCard node={node} compact={compact} height={chart} />;
      case "rhythm":
        return <RhythmCard node={node} compact={compact} title={t("Rhythm")} />;
      case "kpi":
        return <KpiPanel node={node} compact={compact} />;
    }
  };

  return (
    <Box data-testid="wall" style={{ width: "100vw", height: "100vh", overflow: "hidden", display: "flex", flexDirection: "column", background: "var(--mantine-color-body)" }}>
      <Group justify="space-between" px="md" h={TOP_BAR} wrap="nowrap" style={{ flex: "none", borderBottom: "1px solid var(--mantine-color-default-border)" }}>
        <Group gap="md" wrap="nowrap">
          <Logo />
          <Title order={3}>{layout === "grid" ? t("Overview") : titles[current]}</Title>
          {node && <Badge variant="light">{node}</Badge>}
          {paused && <Badge color="orange">{t("Paused")}</Badge>}
        </Group>
        <Text size="xl" fw={600} data-testid="wall-clock">
          {clock.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}
        </Text>
      </Group>
      <Box style={{ flex: "none", height: 3 }} aria-hidden>
        {rotating && !noMotion && <Box h={3} bg="blue" style={{ width: filled ? "100%" : 0, transition: filled ? `width ${every}s linear` : "none" }} />}
      </Box>
      <Box data-panel={layout === "grid" ? "grid" : current} p="md" style={{ flex: 1, minHeight: 0, overflow: "hidden" }}>
        {layout === "grid" ? (
          <SimpleGrid cols={2} spacing="md" h="100%" style={{ gridAutoRows: "1fr" }}>
            {panels.map((p) => (
              <Box key={p} style={{ minHeight: 0, overflow: "hidden" }}>
                {render(p, true)}
              </Box>
            ))}
          </SimpleGrid>
        ) : (
          render(current, true)
        )}
      </Box>
      {ticker && (
        <Box style={{ flex: "none", height: TICKER_BAR }}>
          <Ticker enabled={ticker} paused={hidden || paused} />
        </Box>
      )}
    </Box>
  );
}
