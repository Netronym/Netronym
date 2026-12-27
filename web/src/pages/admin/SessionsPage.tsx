import { Badge, Button, Table, Text } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { confirmDelete, showError, when } from "../../components/util";

export function SessionsPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { can } = useAuth();
  const sessions = useQuery({ queryKey: ["admin", "sessions"], queryFn: () => unwrap(api.GET("/admin/sessions")) });
  const remove = useMutation({
    mutationFn: (id: string) => unwrap(api.DELETE("/admin/sessions/{id}", { params: { path: { id } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["admin"] }),
    onError: showError,
  });
  return (
    <>
      <PageHeader title={t("Sessions")} description={t("Every user's login sessions and API tokens.")} />
      <Table.ScrollContainer minWidth={760}>
        <Table striped>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t("User")}</Table.Th>
              <Table.Th>{t("Kind")}</Table.Th>
              <Table.Th>{t("Name / browser")}</Table.Th>
              <Table.Th>{t("Last used")}</Table.Th>
              <Table.Th>{t("From")}</Table.Th>
              <Table.Th>{t("Expires")}</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {(sessions.data ?? []).map((s) => (
              <Table.Tr key={s.id}>
                <Table.Td>{s.username}</Table.Td>
                <Table.Td>
                  <Badge variant="light" color={s.kind === "api" ? "grape" : "blue"}>
                    {s.kind === "api" ? t("API token") : t("Login")}
                  </Badge>{" "}
                  {s.current && <Badge variant="outline">{t("this session")}</Badge>}
                </Table.Td>
                <Table.Td>
                  <Text size="sm" lineClamp={1} maw={260}>
                    {s.name ?? s.user_agent ?? "—"}
                  </Text>
                </Table.Td>
                <Table.Td>{when(s.last_seen)}</Table.Td>
                <Table.Td>{s.last_address}</Table.Td>
                <Table.Td>{s.expires ? when(s.expires) : t("never")}</Table.Td>
                <Table.Td>
                  {can("administration", "delete") && !s.current && (
                    <Button size="xs" variant="subtle" color="red" onClick={() => confirmDelete(s.name ?? t("this session"), () => remove.mutate(s.id))}>
                      {s.kind === "api" ? t("Delete") : t("End")}
                    </Button>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
    </>
  );
}
