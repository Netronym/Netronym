import { notifications } from "@mantine/notifications";
import { modals } from "@mantine/modals";
import { Text } from "@mantine/core";
import type { TFunction } from "i18next";
import i18n from "../i18n";

/** Shows an error from the API (or anything thrown). */
export function showError(e: unknown) {
  notifications.show({
    color: "red",
    title: i18n.t("Something went wrong"),
    message: e instanceof Error ? e.message : String(e),
    autoClose: 8000,
  });
}

/** A warning that stays until dismissed. */
export function showWarning(title: string, message: string) {
  notifications.show({ color: "yellow", title, message, autoClose: false });
}

export function showSaved(message?: string) {
  notifications.show({ color: "green", message: message ?? i18n.t("Saved") });
}

/** Asks before deleting. */
export function confirmDelete(what: string, onConfirm: () => void) {
  modals.openConfirmModal({
    // Long names (a list's URL) wrap instead of widening the dialog.
    title: <span style={{ overflowWrap: "anywhere" }}>{i18n.t("Delete {{what}}?", { what })}</span>,
    children: <Text size="sm">{i18n.t("This cannot be undone.")}</Text>,
    labels: { confirm: i18n.t("Delete"), cancel: i18n.t("Cancel") },
    confirmProps: { color: "red" },
    onConfirm,
  });
}

/** A date for people, in the browser's locale. */
export function when(s?: string | null) {
  return s ? new Date(s).toLocaleString() : "—";
}

/** The display name of a blocking mode (`null_ip` is "Null address"). */
export function blockingModeName(mode: string | undefined, t: TFunction): string {
  switch (mode) {
    case "null_ip":
      return t("Null address");
    case "nxdomain":
      return "NXDOMAIN";
    case "refused":
      return "REFUSED";
    case "custom_ip":
      return t("Custom address");
    default:
      return t("Default");
  }
}
