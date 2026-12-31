// One change history entry's differences: tables of before and after, record lines, notes.
import { Badge, Code, Group, Stack, Table, Text } from "@mantine/core";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { type AuditEntry, formatValue } from "./audit";

type Change = AuditEntry["changes"][number];
type Op = Extract<Change, { kind: "settings" }>["ops"][number];

function OpsTable({ ops }: { ops: Op[] }) {
  const { t } = useTranslation();
  return (
    <Table withTableBorder verticalSpacing={4} fz="sm">
      <Table.Thead>
        <Table.Tr>
          <Table.Th>{t("Path")}</Table.Th>
          <Table.Th>{t("Before")}</Table.Th>
          <Table.Th>{t("After")}</Table.Th>
        </Table.Tr>
      </Table.Thead>
      <Table.Tbody>
        {ops.map((o, i) => (
          <Table.Tr key={`${o.path}-${i}`} data-testid="change-op">
            <Table.Td>
              <Code>{o.path || "—"}</Code>
            </Table.Td>
            <Table.Td colSpan={o.secret ? 2 : 1} style={{ wordBreak: "break-all" }}>
              {o.secret ? (
                <Text size="sm" c="dimmed">
                  {t("changed (secret)")}
                </Text>
              ) : (
                (o.old !== undefined && o.old !== null) || (o.new === undefined && !o.added?.length && !o.removed?.length) ? formatValue(o.old) : ""
              )}
            </Table.Td>
            {!o.secret && (
              <Table.Td style={{ wordBreak: "break-all" }}>
                {o.reordered && (
                  <Badge variant="light" color="gray">
                    {t("order changed")}
                  </Badge>
                )}
                {o.added?.map((a, k) => (
                  <Badge key={`a${k}`} variant="light" color="green" mr={4} style={{ textTransform: "none" }}>
                    + {formatValue(a)}
                  </Badge>
                ))}
                {o.removed?.map((a, k) => (
                  <Badge key={`r${k}`} variant="light" color="red" mr={4} style={{ textTransform: "none" }}>
                    − {formatValue(a)}
                  </Badge>
                ))}
                {o.new !== undefined && o.new !== null && formatValue(o.new)}
              </Table.Td>
            )}
          </Table.Tr>
        ))}
      </Table.Tbody>
    </Table>
  );
}

function Lines({ lines, sign, color }: { lines: string[]; sign: string; color: string }) {
  return (
    <>
      {lines.map((l, i) => (
        <Text key={`${sign}${i}`} ff="monospace" size="xs" c={color} style={{ wordBreak: "break-all" }} data-testid="record-line">
          {sign} {l}
        </Text>
      ))}
    </>
  );
}

function titleOf(c: Change, t: TFunction): string {
  switch (c.kind) {
    case "settings":
      return t("Settings");
    case "filtering":
      return t("Filtering");
    case "users":
      return t("Users and roles");
    case "zone_state":
      return t("Zone {{zone}} settings", { zone: c.zone });
    case "zone":
      return t("Zone {{zone}}", { zone: c.zone });
    default:
      return t("Note");
  }
}

export function ChangeView({ entry }: { entry: AuditEntry }) {
  const { t } = useTranslation();
  const request = entry.details?.request;
  const tool = entry.details?.tool;
  return (
    <Stack gap="sm" p="xs">
      {typeof tool === "string" && (
        <Text size="sm" c="dimmed">
          {t("MCP tool {{tool}}", { tool })}
        </Text>
      )}
      {entry.changes.length === 0 && request === undefined && (
        <Text size="sm" c="dimmed">
          {t("Nothing more was recorded for this action.")}
        </Text>
      )}
      {entry.changes.map((c, i) => (
        <Stack key={i} gap={4}>
          {c.kind !== "note" && (
            <Group gap="xs">
              <Text fw={600} size="sm">
                {titleOf(c, t)}
              </Text>
            </Group>
          )}
          {(c.kind === "settings" || c.kind === "filtering" || c.kind === "users" || c.kind === "zone_state") && (
            <>
              <OpsTable ops={c.ops} />
              {!!c.truncated && (
                <Text size="xs" c="dimmed">
                  {t("{{n}} more not shown", { n: c.truncated })}
                </Text>
              )}
            </>
          )}
          {c.kind === "zone" && (
            <>
              <Lines lines={c.added} sign="+" color="green" />
              <Lines lines={c.removed} sign="−" color="red" />
              {!!c.truncated && (
                <Text size="xs" c="dimmed">
                  {t("{{n}} more not shown", { n: c.truncated })}
                </Text>
              )}
            </>
          )}
          {c.kind === "note" && <Text size="sm">{c.text}</Text>}
        </Stack>
      ))}
      {request !== undefined && (
        <details>
          <summary>
            <Text span size="sm">
              {t("Request")}
            </Text>
          </summary>
          <Code block>{JSON.stringify(request, null, 2)}</Code>
        </details>
      )}
    </Stack>
  );
}
