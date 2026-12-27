import { Checkbox, Group } from "@mantine/core";
import { useTranslation } from "react-i18next";

export type Access = "view" | "modify" | "delete";
export const ACCESS: Access[] = ["view", "modify", "delete"];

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
    <Group gap="md" wrap="nowrap">
      {ACCESS.map((a) => (
        <Checkbox
          key={a}
          aria-label={`${label}: ${names[a]}`}
          checked={value.includes(a)}
          disabled={disabled}
          onChange={(e) => toggle(a, e.currentTarget.checked)}
        />
      ))}
    </Group>
  );
}
