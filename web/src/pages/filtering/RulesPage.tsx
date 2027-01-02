import { Alert, Button, Code, Group, Table, Text, Textarea } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { PreviewButton } from "../../components/PreviewButton";
import { showError, showSaved } from "../../components/util";

const syntax: [string, string][] = [
  ["||example.com^", "Blocks example.com and all its subdomains"],
  ["@@||example.com^", "Allows example.com and its subdomains, overriding blocks"],
  ["0.0.0.0 example.com", "Hosts-file syntax: blocks exactly example.com"],
  ["/ads[0-9]+\\./", "Regular expression, matched against the name"],
  ["||example.com^$client=192.168.1.5", "Applies only to that client (address, network or client name)"],
  ["||example.com^$ctag=kids", "Applies only to clients with that tag"],
  ["||example.com^$dnstype=AAAA", "Applies only to that query type"],
  ["||example.com^$dnsrewrite=1.2.3.4", "Answers with that address (or name) instead of blocking"],
  ["||example.com^$important", "Wins over allow (@@) rules"],
  ["! a comment", "Comment line, ignored"],
];

export function RulesPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => unwrap(api.GET("/filtering/rules")) });
  const [text, setText] = useState("");
  useEffect(() => {
    if (rules.data) setText(rules.data.rules.join("\n"));
  }, [rules.data]);
  const save = useMutation({
    mutationFn: () => unwrap(api.PUT("/filtering/rules", { body: { rules: text.split("\n") } })),
    onSuccess: (data) => {
      qc.setQueryData(["rules"], data);
      void qc.invalidateQueries({ queryKey: ["filtering"] });
      showSaved(t("Rules saved and applied"));
    },
    onError: showError,
  });
  const dirty = rules.data !== undefined && text !== rules.data.rules.join("\n");
  return (
    <>
      <PageHeader
        title={t("Custom rules")}
        description={t("Rules for every client, in AdGuard syntax. Groups and clients can add their own.")}
        actions={
          can("filtering", "modify") && (
            <>
              <PreviewButton disabled={!dirty} change={() => ({ op: "put_rules", body: { rules: text.split("\n") } })} />
              <Button onClick={() => save.mutate()} loading={save.isPending} disabled={!dirty}>
                {t("Save")}
              </Button>
            </>
          )
        }
      />
      <Textarea
        aria-label={t("Custom rules")}
        autosize
        minRows={14}
        maxRows={40}
        readOnly={!can("filtering", "modify")}
        styles={{ input: { fontFamily: "monospace", fontSize: 13 } }}
        value={text}
        onChange={(e) => setText(e.currentTarget.value)}
        placeholder={"||ads.example.com^\n@@||allowed.example.com^\n127.0.0.1 blocked.example\n/regex-ads[0-9]+/\n! comment"}
      />
      <Alert variant="light" mt="md" title={t("Syntax")}>
        <Table withRowBorders={false} verticalSpacing={4} horizontalSpacing="md" fz="sm">
          <Table.Tbody>
            {syntax.map(([example, what]) => (
              <Table.Tr key={example}>
                <Table.Td w="1%" style={{ whiteSpace: "nowrap" }}>
                  <Code>{example}</Code>
                </Table.Td>
                <Table.Td>{t(what)}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Alert>
      <Group mt="xs">
        <Text size="xs" c="dimmed">
          {t("Test a rule on the Check a name page.")}
        </Text>
      </Group>
    </>
  );
}
