import { Alert, Badge, Button, Group, Stack, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { useAuth } from "../auth";

/** The alerts of this node; `node` (in a cluster) is another node's name, or `cluster` for every node's. */
export function useMessages(node = "") {
  const { can } = useAuth();
  return useQuery({
    queryKey: ["messages", node],
    queryFn: () => unwrap(api.GET("/messages", { params: { query: { node: node || undefined } } })),
    enabled: can("dashboard"),
    refetchInterval: 60_000,
  });
}

export const LEVEL_COLORS: Record<string, string> = { error: "red", warning: "orange", info: "blue" };

/** Server messages as alerts, each with a link to the page about it. */
export function MessageList({ list }: { list: Schemas["ServerMessage"][] }) {
  const { t } = useTranslation();
  return (
    <Stack gap="xs">
      {list.map((m) => (
        <Alert key={`${m.node ?? ""}/${m.code}/${m.text}`} color={LEVEL_COLORS[m.level] ?? "gray"} variant="light" title={t(m.level)}>
          <Group justify="space-between" wrap="nowrap">
            <Group gap="xs" wrap="nowrap">
              {m.node && (
                <Badge variant="outline" size="sm" tt="none" data-testid="message-node">
                  {m.node}
                </Badge>
              )}
              <Text size="sm">{m.text}</Text>
            </Group>
            {m.link && /^https?:/.test(m.link) ? (
              <Button component="a" href={m.link} target="_blank" rel="noreferrer" size="compact-xs" variant="subtle">
                {t("Open")}
              </Button>
            ) : m.link ? (
              <Button component={Link} to={m.link} size="compact-xs" variant="subtle">
                {t("Open")}
              </Button>
            ) : null}
          </Group>
        </Alert>
      ))}
    </Stack>
  );
}
