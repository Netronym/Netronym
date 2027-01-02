import { Box, Checkbox, Group, Text } from "@mantine/core";
import { useTranslation } from "react-i18next";

export type Access = "view" | "modify" | "delete";
export const ACCESS: Access[] = ["view", "modify", "delete"];

/** Each column is this wide, so the headings of `AccessHeaders` sit over their checkboxes. */
const COLUMN_WIDTH = 64;

/** The View / Modify / Delete headings above a column of `AccessChecks`. */
export function AccessHeaders() {
  const { t } = useTranslation();
  const names: Record<Access, string> = { view: t("View"), modify: t("Modify"), delete: t("Delete") };
  return (
    <Group gap={0} wrap="nowrap" miw={COLUMN_WIDTH * ACCESS.length}>
      {ACCESS.map((a) => (
        <Text key={a} size="xs" w={COLUMN_WIDTH} miw={COLUMN_WIDTH} ta="center" style={{ flexShrink: 0 }}>
          {names[a]}
        </Text>
      ))}
    </Group>
  );
}

/** View / modify / delete checkboxes for one row. Modify and delete turn view on with them. */
export function AccessChecks({ value, onChange, label, disabled }: { value: Access[]; onChange: (v: Access[]) => void; label: string; disabled?: boolean }) {
  const { t } = useTranslation();
  const names: Record<Access, string> = { view: t("View"), modify: t("Modify"), delete: t("Delete") };
  const toggle = (a: Access, on: boolean) => {
    let next = on ? [...new Set([...value, a])] : value.filter((x) => x !== a);
    if (on && a !== "view") next = [...new Set([...next, "view" as Access])];
    if (!on && a === "view") next = [];
    onChange(ACCESS.filter((x) => next.includes(x)));
  };
  return (
    <Group gap={0} wrap="nowrap" miw={COLUMN_WIDTH * ACCESS.length}>
      {ACCESS.map((a) => (
        <Box key={a} w={COLUMN_WIDTH} miw={COLUMN_WIDTH} style={{ display: "flex", justifyContent: "center", flexShrink: 0 }}>
          <Checkbox
            aria-label={`${label}: ${names[a]}`}
            checked={value.includes(a)}
            disabled={disabled}
            onChange={(e) => toggle(a, e.currentTarget.checked)}
          />
        </Box>
      ))}
    </Group>
  );
}
