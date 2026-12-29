import { Anchor, Checkbox, Group, SimpleGrid, Stack, Text } from "@mantine/core";
import { useTranslation } from "react-i18next";
import type { Schemas } from "../api/client";

export type Part = Schemas["Part"];

/** Every section, in the order the server lists them, with what each holds. */
export const SECTIONS: { value: Part; label: string; description: string }[] = [
  { value: "server", label: "Server", description: "Listeners, DNSSEC, cookies, TLS, rate limits" },
  { value: "resolving", label: "Resolving", description: "Recursion, forwarders, cache, ECS, outgoing proxy" },
  { value: "filtering", label: "Filtering", description: "Lists, rules, rewrites, blocked services, clients and groups" },
  { value: "zones", label: "Zones", description: "Hosted zones, TSIG keys, default records" },
  { value: "dhcp", label: "DHCP", description: "Scopes, reservations and leases" },
  { value: "web", label: "Web service", description: "Web UI settings, single sign-on, LDAP" },
  { value: "logging", label: "Logging", description: "Server log, query log and statistics settings, log export" },
  { value: "users", label: "Users", description: "Users, roles and API tokens" },
  { value: "apps", label: "Record types", description: "Settings and files of the APP record types (DNS apps)" },
  { value: "history", label: "History", description: "The query log and statistics themselves" },
];

/** Checkboxes for sections; `available` limits them (the others are shown disabled). */
export function SectionPicker({
  value,
  onChange,
  available,
  label,
  description,
}: {
  value: Part[];
  onChange: (v: Part[]) => void;
  available?: Part[];
  label?: string;
  description?: string;
}) {
  const { t } = useTranslation();
  const usable = SECTIONS.filter((s) => !available || available.includes(s.value)).map((s) => s.value);
  return (
    <Stack gap={4}>
      <Group justify="space-between" align="flex-end">
        <div>
          {label && (
            <Text size="sm" fw={500}>
              {label}
            </Text>
          )}
          {description && (
            <Text size="xs" c="dimmed">
              {description}
            </Text>
          )}
        </div>
        <Group gap="xs">
          <Anchor component="button" type="button" size="xs" onClick={() => onChange(usable)}>
            {t("All")}
          </Anchor>
          <Anchor component="button" type="button" size="xs" onClick={() => onChange([])}>
            {t("None")}
          </Anchor>
        </Group>
      </Group>
      <Checkbox.Group value={value} onChange={(v) => onChange(v as Part[])}>
        <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs" mt={4}>
          {SECTIONS.map((s) => (
            <Checkbox
              key={s.value}
              value={s.value}
              disabled={!usable.includes(s.value)}
              label={t(s.label)}
              description={t(s.description)}
            />
          ))}
        </SimpleGrid>
      </Checkbox.Group>
    </Stack>
  );
}
