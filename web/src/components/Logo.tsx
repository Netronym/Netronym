import { Group, Text } from "@mantine/core";

export function Logo() {
  return (
    <Group gap={8} wrap="nowrap">
      <img src="favicon.svg" width={28} height={28} alt="" />
      <Text fw={700} size="lg">
        Netronym
      </Text>
    </Group>
  );
}
