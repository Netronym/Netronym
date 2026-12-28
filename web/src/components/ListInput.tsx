import { ActionIcon, Group, TagsInput, Text, Textarea, Tooltip } from "@mantine/core";
import { useLocalStorage } from "@mantine/hooks";
import { IconLetterCase, IconList, IconTags } from "@tabler/icons-react";
import { useEffect, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

export type ListMode = "tags" | "lines";

/** How list fields are edited, remembered in the browser for every list field. */
export function useListMode() {
  return useLocalStorage<ListMode>({ key: "netronym-list-mode", defaultValue: "tags" });
}

/** Trimmed, without empty entries or repeats, and sorted A-Z (case-insensitive) with `sort`. */
export function cleanList(values: string[], sort: boolean): string[] {
  const seen = new Set<string>();
  const out = values.map((v) => v.trim()).filter((v) => v && !seen.has(v) && seen.add(v));
  return sort ? out.sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base", numeric: true })) : out;
}

/** A label with a button that switches every list field between tags and one entry per line. */
export function ListLabel({ label, mode, setMode, extra }: { label: ReactNode; mode: ListMode; setMode: (m: ListMode) => void; extra?: ReactNode }) {
  const { t } = useTranslation();
  return (
    <Group gap={6} wrap="nowrap" component="span" style={{ display: "inline-flex" }}>
      <span>{label}</span>
      <Tooltip label={mode === "tags" ? t("Edit as text, one per line") : t("Edit as tags")}>
        <ActionIcon
          component="span"
          role="button"
          tabIndex={0}
          size="xs"
          variant="subtle"
          aria-label={mode === "tags" ? t("Edit as text, one per line") : t("Edit as tags")}
          onClick={(e: React.MouseEvent) => {
            e.preventDefault();
            setMode(mode === "tags" ? "lines" : "tags");
          }}
          onKeyDown={(e: React.KeyboardEvent) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              setMode(mode === "tags" ? "lines" : "tags");
            }
          }}
        >
          {mode === "tags" ? <IconList size={14} /> : <IconTags size={14} />}
        </ActionIcon>
      </Tooltip>
      {extra}
    </Group>
  );
}

/**
 * A list of strings, edited as tags or as text with one entry per line (the choice applies to
 * every list field). With `sort`, entries are kept A-Z; leave it off where the order matters
 * (servers tried in turn, access lists).
 */
export function ListInput({
  label,
  description,
  placeholder,
  value,
  onChange,
  sort = false,
  clearable,
  required,
  disabled,
}: {
  label: ReactNode;
  description?: ReactNode;
  placeholder?: string;
  value: string[];
  onChange: (v: string[]) => void;
  sort?: boolean;
  clearable?: boolean;
  required?: boolean;
  disabled?: boolean;
}) {
  const { t } = useTranslation();
  const [mode, setMode] = useListMode();
  const [text, setText] = useState(value.join("\n"));
  const [editing, setEditing] = useState(false);
  useEffect(() => {
    if (!editing) setText(value.join("\n"));
  }, [value, editing]);
  const commit = (lines: string) => onChange(cleanList(lines.split(/\r?\n/), sort));
  const header = (
    <ListLabel
      label={label}
      mode={mode}
      setMode={setMode}
      extra={
        sort && (
          <Tooltip label={t("Kept A-Z")}>
            <IconLetterCase size={14} style={{ opacity: 0.5 }} aria-label={t("Kept A-Z")} />
          </Tooltip>
        )
      }
    />
  );
  if (mode === "lines") {
    return (
      <Textarea
        label={header}
        description={
          <>
            {description}
            {description && " · "}
            <Text span size="xs" c="dimmed">
              {t("{{n}} entries, one per line", { n: value.length })}
            </Text>
          </>
        }
        placeholder={placeholder?.split(/,\s*/).join("\n")}
        autosize
        minRows={2}
        maxRows={16}
        styles={{ input: { fontFamily: "monospace" } }}
        value={text}
        required={required}
        disabled={disabled}
        onFocus={() => setEditing(true)}
        onChange={(e) => setText(e.currentTarget.value)}
        onBlur={() => {
          setEditing(false);
          commit(text);
        }}
      />
    );
  }
  return (
    <TagsInput
      label={header}
      description={description}
      placeholder={placeholder}
      value={value}
      onChange={(v) => onChange(cleanList(v, sort))}
      clearable={clearable}
      required={required}
      disabled={disabled}
      splitChars={[",", "\n"]}
    />
  );
}
