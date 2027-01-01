// The resolver cache: browse by name, remove a name and everything below it, or flush it all.
import { Anchor, Breadcrumbs, Button, Card, Group, Table, Text, TextInput } from "@mantine/core";
import { IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router";
import { api, unwrap } from "../api/client";
import { useAuth } from "../auth";
import { CacheSizingCard } from "../components/CacheSizingCard";
import { PageHeader } from "../components/PageHeader";
import { confirmDelete, showError, showSaved } from "../components/util";

/** `a.b.example.` → [".", "example.", "b.example.", "a.b.example."]. */
function ancestors(name: string): string[] {
  const labels = name.replace(/\.$/, "").split(".").filter(Boolean);
  const out = ["."];
  for (let i = labels.length - 1; i >= 0; i--) out.push(`${labels.slice(i).join(".")}.`);
  return out;
}

export function CachePage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const name = params.get("name") || ".";
  const [search, setSearch] = useState("");
  const go = (n: string) => setParams(n === "." ? {} : { name: n });
  const listing = useQuery({
    queryKey: ["cache", name],
    queryFn: () => unwrap(api.GET("/cache", { params: { query: { name } } })),
  });
  const done = () => void qc.invalidateQueries({ queryKey: ["cache"] });
  const flush = useMutation({
    mutationFn: () => unwrap(api.DELETE("/cache")),
    onSuccess: (r) => {
      showSaved(t("Cache flushed: {{n}} entries removed", { n: r.removed.toLocaleString() }));
      go(".");
      done();
    },
    onError: showError,
  });
  const remove = useMutation({
    mutationFn: (n: string) => unwrap(api.DELETE("/cache/{name}", { params: { path: { name: n } } })),
    onSuccess: (_, n) => {
      showSaved(t("Removed {{name}} from the cache", { name: n }));
      if (n === name) {
        const up = ancestors(name);
        go(up[up.length - 2] ?? ".");
      }
      done();
    },
    onError: showError,
  });
  const del = can("cache", "delete");
  const data = listing.data;
  return (
    <>
      <PageHeader
        title={t("Cache")}
        description={t("Answers the resolver keeps, by name. Removing a name removes everything below it, in every group's cache too.")}
        actions={
          del && (
            <Button color="red" variant="light" leftSection={<IconTrash size={16} />} onClick={() => confirmDelete(t("every cached answer"), () => flush.mutate())}>
              {t("Flush the cache")}
            </Button>
          )
        }
      />
      {data?.sizing && <CacheSizingCard sizing={data.sizing} />}
      <Card withBorder mb="md">
        <Group justify="space-between" align="flex-end">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (search.trim()) go(search.trim().endsWith(".") ? search.trim() : `${search.trim()}.`);
            }}
          >
            <Group align="flex-end" gap="xs">
              <TextInput label={t("Go to a name")} placeholder="example.com" value={search} onChange={(e) => setSearch(e.currentTarget.value)} />
              <Button type="submit" variant="default">
                {t("Show")}
              </Button>
            </Group>
          </form>
          <Text size="sm" c="dimmed">
            {t("{{n}} entries cached", { n: (data?.total_entries ?? 0).toLocaleString() })}
          </Text>
        </Group>
      </Card>
      <Group justify="space-between" mb="xs">
        <Breadcrumbs separator="›">
          {ancestors(name).map((n) => (
            <Anchor key={n} component="button" type="button" onClick={() => go(n)} fw={n === name ? 600 : undefined}>
              {n === "." ? t("root") : n.split(".")[0]}
            </Anchor>
          ))}
        </Breadcrumbs>
        {del && name !== "." && (
          <Button size="compact-sm" variant="subtle" color="red" onClick={() => remove.mutate(name)}>
            {t("Remove {{name}}", { name })}
          </Button>
        )}
      </Group>
      {(data?.records.length ?? 0) > 0 && (
        <Card withBorder padding={0} mb="md">
          <Table striped aria-label={t("Records")}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Type")}</Table.Th>
                <Table.Th>{t("TTL")}</Table.Th>
                <Table.Th>{t("Data")}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {data?.records.map((r, i) => (
                <Table.Tr key={i}>
                  <Table.Td>{r.type}</Table.Td>
                  <Table.Td>{r.ttl}</Table.Td>
                  <Table.Td ff="monospace" style={{ wordBreak: "break-all" }}>
                    {r.rdata}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
      <Card withBorder padding={0}>
        <Table highlightOnHover aria-label={t("Names below")}>
          <Table.Tbody>
            {data?.children.map((c) => (
              <Table.Tr key={c}>
                <Table.Td>
                  <Anchor component="button" type="button" onClick={() => go(c)}>
                    {c}
                  </Anchor>
                </Table.Td>
                <Table.Td>
                  <Group justify="flex-end">
                    {del && (
                      <Button size="compact-xs" variant="subtle" color="red" onClick={() => remove.mutate(c)}>
                        {t("Remove")}
                      </Button>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        {data && data.children.length === 0 && data.records.length === 0 && (
          <Text c="dimmed" ta="center" p="lg">
            {t("Nothing cached here.")}
          </Text>
        )}
        {data?.truncated && (
          <Text c="dimmed" size="sm" ta="center" p="sm">
            {t("Only the first 1,000 names are shown.")}
          </Text>
        )}
      </Card>
    </>
  );
}
