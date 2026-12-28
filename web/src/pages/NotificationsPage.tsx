import { Text } from "@mantine/core";
import { useTranslation } from "react-i18next";
import { MessageList, useMessages } from "../components/Messages";
import { PageHeader } from "../components/PageHeader";

/** Everything that needs attention, worst first. */
export function NotificationsPage() {
  const { t } = useTranslation();
  const messages = useMessages();
  const list = messages.data ?? [];
  return (
    <>
      <PageHeader title={t("Notifications")} description={t("Things that need attention, worst first. They clear by themselves once fixed.")} />
      {messages.isSuccess && list.length === 0 ? <Text c="dimmed">{t("Nothing needs attention.")}</Text> : <MessageList list={list} />}
    </>
  );
}
