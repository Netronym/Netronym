import { Badge, Card, Group, Table, Text, Title } from "@mantine/core";
import { useTranslation } from "react-i18next";
import type { components } from "../api/schema";
import { formatStep, sizingColor } from "./cacheSizing";

/** Whether the cache is the right size, with what a larger one would have gained. */
export function CacheSizingCard({ sizing }: { sizing: components["schemas"]["CacheSizing"] }) {
  const { t } = useTranslation();
  return (
    <Card withBorder mb="md">
      <Group gap="sm" mb="xs">
        <Title order={5}>{t("Cache size")}</Title>
        <Badge color={sizingColor(sizing.verdict)} variant="light">
          {t(sizing.verdict)}
        </Badge>
      </Group>
      <Text size="sm">{sizing.advice}</Text>
      <Text size="xs" c="dimmed" mt="xs">
        {t("Hit rate {{rate}}% of {{n}} lookups · peak {{peak}} of {{max}} entries · {{evicted}} evicted", {
          rate: sizing.hit_percent.toFixed(1),
          n: sizing.lookups.toLocaleString(),
          peak: sizing.peak_entries.toLocaleString(),
          max: sizing.maximum_entries.toLocaleString(),
          evicted: sizing.evictions.toLocaleString(),
        })}
      </Text>
      {sizing.steps.length > 0 && (
        <Table fz="sm" mt="xs" w="auto" aria-label={t("Larger cache sizes")}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("Size")}</Table.Th>
              <Table.Th>{t("Entries")}</Table.Th>
              <Table.Th>{t("Extra hits")}</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {sizing.steps.map((s) => {
              const f = formatStep(s);
              return (
                <Table.Tr key={s.size_percent}>
                  <Table.Td>{f.size}</Table.Td>
                  <Table.Td>{f.entries}</Table.Td>
                  <Table.Td>{f.extra}</Table.Td>
                </Table.Tr>
              );
            })}
          </Table.Tbody>
        </Table>
      )}
    </Card>
  );
}
