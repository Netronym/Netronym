import { ActionIcon, Button, Group, Modal, Stack, Switch, Table, Text, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { PreviewButton } from "../../components/PreviewButton";
import { confirmDelete, showError } from "../../components/util";

type Rewrite = Schemas["Rewrite"];

export function RewritesPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const rewrites = useQuery({ queryKey: ["rewrites"], queryFn: () => unwrap(api.GET("/filtering/rewrites")) });
  const [opened, { open, close }] = useDisclosure();
  const form = useForm({
    initialValues: { domain: "", answer: "" },
    validate: {
      domain: (v) => (v.trim() ? null : t("Enter a domain (*.example.com for subdomains)")),
      answer: (v) => (v.trim() ? null : t("Enter an address or a domain name")),
    },
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["rewrites"] });
  const add = useMutation({
    mutationFn: (v: { domain: string; answer: string }) => unwrap(api.POST("/filtering/rewrites", { body: { domain: v.domain.trim(), answer: v.answer.trim() } })),
    onSuccess: () => {
      close();
      form.reset();
      void refresh();
    },
    onError: showError,
  });
  const replace = useMutation({
    mutationFn: (list: Rewrite[]) => unwrap(api.PUT("/filtering/rewrites", { body: list })),
    onSuccess: (data) => qc.setQueryData(["rewrites"], data),
    onError: showError,
  });
  const remove = useMutation({
    mutationFn: (r: Rewrite) => unwrap(api.DELETE("/filtering/rewrites", { body: { domain: r.domain, answer: r.answer } })),
    onSuccess: refresh,
    onError: showError,
  });
  const list = rewrites.data ?? [];
  return (
    <>
      <PageHeader
        title={t("DNS rewrites")}
        description={t("Answer a domain with your own address or name: an IP address, another domain (CNAME), or A/AAAA to exempt that type.")}
        actions={can("filtering", "modify") && <Button onClick={open}>{t("Add a rewrite")}</Button>}
      />
      <Table striped highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{t("On")}</Table.Th>
            <Table.Th>{t("Domain")}</Table.Th>
            <Table.Th>{t("Answer")}</Table.Th>
            <Table.Th />
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {list.map((r, i) => (
            <Table.Tr key={`${r.domain} ${r.answer}`}>
              <Table.Td>
                <Switch
                  checked={r.enabled ?? true}
                  disabled={!can("filtering", "modify")}
                  onChange={() => replace.mutate(list.map((x, j) => (j === i ? { ...x, enabled: !(x.enabled ?? true) } : x)))}
                  aria-label={t("Enabled")}
                />
              </Table.Td>
              <Table.Td>
                <Text ff="monospace" size="sm">
                  {r.domain}
                </Text>
              </Table.Td>
              <Table.Td>
                <Text ff="monospace" size="sm">
                  {r.answer}
                </Text>
              </Table.Td>
              <Table.Td>
                {can("filtering", "delete") && (
                  <ActionIcon variant="subtle" color="red" onClick={() => confirmDelete(r.domain, () => remove.mutate(r))} aria-label={t("Delete")}>
                    <IconTrash size={16} />
                  </ActionIcon>
                )}
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
      {list.length === 0 && (
        <Text c="dimmed" ta="center" mt="xl">
          {t("No rewrites yet.")}
        </Text>
      )}
      <Modal opened={opened} onClose={close} title={t("Add a rewrite")}>
        <form onSubmit={form.onSubmit((v) => add.mutate(v))}>
          <Stack>
            <TextInput label={t("Domain")} placeholder="nas.home.arpa or *.example.com" {...form.getInputProps("domain")} />
            <TextInput label={t("Answer")} placeholder="192.168.1.10, other.example.com or A" {...form.getInputProps("answer")} />
            <Group justify="flex-end">
              <PreviewButton change={() => ({ op: "add_rewrite", body: { domain: form.values.domain.trim(), answer: form.values.answer.trim() } })} disabled={!form.values.domain.trim() || !form.values.answer.trim()} />
              <Button type="submit" loading={add.isPending}>
                {t("Add")}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </>
  );
}
