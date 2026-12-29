import { Select } from "@mantine/core";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { PRESETS, presetLabel, type Preset } from "./forwarders";

/**
 * A picker of well-known public resolvers. It holds no value: each pick calls `onPick` (which
 * adds the preset's addresses, or uses the first one where only one server fits).
 */
export function ForwarderQuickSelect({ onPick, description, disabled, w }: { onPick: (p: Preset) => void; description?: string; disabled?: boolean; w?: number }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState("");
  const data = useMemo(() => {
    const groups = new Map<string, { value: string; label: string }[]>();
    for (const p of PRESETS) {
      const items = groups.get(p.provider) ?? [];
      items.push({ value: p.id, label: presetLabel(p) });
      groups.set(p.provider, items);
    }
    return [...groups].map(([group, items]) => ({ group, items }));
  }, []);
  return (
    <Select
      label={t("Quick select")}
      description={description}
      placeholder={t("Pick a public resolver…")}
      data={data}
      value={null}
      searchable
      searchValue={search}
      onSearchChange={setSearch}
      disabled={disabled}
      maxDropdownHeight={320}
      w={w}
      comboboxProps={{ width: "max-content" }}
      onChange={(id) => {
        const p = PRESETS.find((x) => x.id === id);
        setSearch("");
        if (p) onPick(p);
      }}
    />
  );
}
