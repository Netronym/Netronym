// The certificates in use and when they expire.
import { Badge, Card, Stack, Text, Title } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../api/client";

/** `warnDays`: the warning colour starts when fewer days are left (`[probes] cert_warn_days`). */
export function TlsStatus({ warnDays = 14 }: { warnDays?: number }) {
  const { t } = useTranslation();
  const status = useQuery({ queryKey: ["tls-status"], queryFn: () => unwrap(api.GET("/settings/tls-status")) });
  const list = status.data ?? [];
  if (list.length === 0) return null;
  return (
    <Stack mt="lg" gap="xs">
      <Title order={5}>{t("Certificates in use")}</Title>
      {list.map((c) => (
        <Card key={c.purpose} withBorder padding="sm">
          <Text size="sm" fw={500}>
            {t(c.purpose)}
          </Text>
          {c.error ? (
            <Text size="sm" c="red">
              {c.error}
            </Text>
          ) : (
            c.certificate && (
              <>
                <Text size="xs" c="dimmed">
                  {c.certificate.names.join(", ") || c.certificate.subject}
                  {c.certificate.self_signed ? ` · ${t("self-signed")}` : ` · ${t("issued by {{issuer}}", { issuer: c.certificate.issuer })}`}
                </Text>
                <Badge mt={4} color={c.certificate.days_left < 0 ? "red" : c.certificate.days_left < warnDays ? "orange" : "green"} variant="light">
                  {c.certificate.days_left < 0
                    ? t("expired")
                    : t("expires in {{n}} days ({{date}})", { n: c.certificate.days_left, date: new Date(c.certificate.not_after).toLocaleDateString() })}
                </Badge>
              </>
            )
          )}
        </Card>
      ))}
    </Stack>
  );
}
