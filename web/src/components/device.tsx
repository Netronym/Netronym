import { ActionIcon, Badge, Group, Popover, Stack, Text } from "@mantine/core";
import {
  IconBellRinging,
  IconBulb,
  IconCamera,
  IconCar,
  IconDeviceDesktop,
  IconDeviceGamepad2,
  IconDeviceLaptop,
  IconDeviceMobile,
  IconDeviceTablet,
  IconDeviceTv,
  IconDeviceTvOld,
  IconDeviceWatch,
  IconHelp,
  IconPlug,
  IconPrinter,
  IconQuestionMark,
  IconRobot,
  IconRouter,
  IconServer,
  IconSpeakerphone,
  IconTemperature,
  IconToolsKitchen2,
  IconTopologyStar,
  type Icon,
} from "@tabler/icons-react";
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import type { Schemas } from "../api/client";

export type DeviceClass = Schemas["DeviceClass"];
export type DeviceGuess = Schemas["DeviceGuess"];
type Reason = Schemas["Reason"];

export const CLASS_ICON: Record<DeviceClass, Icon> = {
  phone: IconDeviceMobile,
  tablet: IconDeviceTablet,
  laptop: IconDeviceLaptop,
  desktop: IconDeviceDesktop,
  tv: IconDeviceTv,
  streaming: IconDeviceTvOld,
  speaker: IconSpeakerphone,
  console: IconDeviceGamepad2,
  camera: IconCamera,
  doorbell: IconBellRinging,
  plug: IconPlug,
  bulb: IconBulb,
  thermostat: IconTemperature,
  hub: IconTopologyStar,
  vacuum: IconRobot,
  printer: IconPrinter,
  nas: IconServer,
  network: IconRouter,
  appliance: IconToolsKitchen2,
  wearable: IconDeviceWatch,
  car: IconCar,
  other: IconQuestionMark,
  unknown: IconQuestionMark,
};

/** English names of the classes; wrap in `t()` where shown. */
export const CLASS_LABEL: Record<DeviceClass, string> = {
  phone: "Phone",
  tablet: "Tablet",
  laptop: "Laptop",
  desktop: "Desktop computer",
  tv: "TV",
  streaming: "Streaming player",
  speaker: "Speaker",
  console: "Game console",
  camera: "Camera",
  doorbell: "Doorbell",
  plug: "Smart plug",
  bulb: "Smart bulb",
  thermostat: "Thermostat",
  hub: "Smart home hub",
  vacuum: "Robot vacuum",
  printer: "Printer",
  nas: "Storage (NAS)",
  network: "Network equipment",
  appliance: "Appliance",
  wearable: "Wearable",
  car: "Car",
  other: "Other",
  unknown: "Unknown (don't guess)",
};

/** The classes a person can choose for a client or group: every one but `unknown`. */
export const CLASSES = (Object.keys(CLASS_LABEL) as DeviceClass[]).filter((c) => c !== "unknown");

export function classOptions(t: TFunction): { value: DeviceClass; label: string }[] {
  return CLASSES.map((c) => ({ value: c, label: t(CLASS_LABEL[c]) }));
}

const points = (p: number) => `+${p.toFixed(2)}`;

/** One reason as a sentence, with what it adds to the score. */
export function reasonText(r: Reason, t: TFunction): string {
  switch (r.kind) {
    case "domain":
      return `${t("Asks for {{domain}} ({{n}} queries)", { domain: r.value, n: r.queries ?? 0 })} · ${points(r.points)}`;
    case "vendor":
      return `${t("MAC vendor {{vendor}}", { vendor: r.value })} · ${points(r.points)}`;
    case "name":
      return `${t("Announces the name {{name}}", { name: r.value })} · ${points(r.points)}`;
    case "vendor_mismatch":
      return t("Its MAC vendor is {{vendor}}, not this product's maker: score halved", { vendor: r.value });
  }
}

const CONFIDENCE: Record<DeviceGuess["confidence"], { label: string; variant: string }> = {
  likely: { label: "likely", variant: "filled" },
  possibly: { label: "possibly", variant: "light" },
  set: { label: "set", variant: "outline" },
};

/** The guess of what a device is: an icon, the product, how sure, and a "Why?" popover. */
export function DeviceBadge({ device }: { device: DeviceGuess }) {
  const { t } = useTranslation();
  const Ico = CLASS_ICON[device.class];
  const conf = CONFIDENCE[device.confidence];
  return (
    <Group gap={6} wrap="nowrap" data-testid="device-badge">
      <Ico size={18} aria-hidden />
      <Text size="sm">{device.product ?? t(CLASS_LABEL[device.class])}</Text>
      <Badge size="xs" variant={conf.variant} tt="none">
        {t(conf.label)}
      </Badge>
      <Popover width={340} position="bottom" withArrow shadow="md" withinPortal>
        <Popover.Target>
          <ActionIcon variant="subtle" size="sm" aria-label={t("Why?")}>
            <IconHelp size={16} />
          </ActionIcon>
        </Popover.Target>
        <Popover.Dropdown data-testid="device-why">
          <Stack gap={4}>
            {device.source === "override" && <Text size="sm">{t("Set on client {{name}}", { name: device.override_client ?? "" })}</Text>}
            {device.reasons.map((r, i) => (
              <Text size="sm" key={i}>
                {reasonText(r, t)}
              </Text>
            ))}
            {device.runner_up && <Text size="sm">{t("Could also be: {{product}}", { product: device.runner_up.product })}</Text>}
            <Text size="xs" c="dimmed" mt={4}>
              {t("A guess from local data only; nothing changes until you save.")}
            </Text>
          </Stack>
        </Popover.Dropdown>
      </Popover>
    </Group>
  );
}
