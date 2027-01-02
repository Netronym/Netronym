import { Button, Card, Group, NumberInput, Stack, Switch, Text, Title } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { PolicyEditor, cleanPolicy, type Policy } from "../../components/PolicyEditor";
import { PreviewButton } from "../../components/PreviewButton";
import { mergePatch } from "../../components/patch";
import { showError, showSaved } from "../../components/util";
import { ProtectionCard } from "../DashboardPage";
import { ListInput } from "../../components/ListInput";

export function FilterSettingsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ["filtering"], queryFn: () => unwrap(api.GET("/filtering")) });
  const global = useQuery({ queryKey: ["global"], queryFn: () => unwrap(api.GET("/filtering/global")) });
  const [policy, setPolicy] = useState<Policy>({});
  const [opts, setOpts] = useState({ protection: true, update_interval_hours: 24, max_list_size_mb: 256, stale_after_days: 30, hosts: [] as string[], systemHosts: true, firefox: false, icloud: false, catalogMirrors: true });
  useEffect(() => {
    if (global.data) setPolicy(global.data);
  }, [global.data]);
  useEffect(() => {
    const s = status.data;
    if (s) {
      setOpts({
        protection: s.protection,
        update_interval_hours: s.update_interval_hours,
        max_list_size_mb: s.max_list_size_mb,
        stale_after_days: s.stale_after_days,
        hosts: s.hosts_files ?? [],
        systemHosts: s.hosts_files == null,
        firefox: s.block_firefox_doh,
        icloud: s.block_icloud_private_relay,
        catalogMirrors: s.catalog_mirrors,
      });
    }
  }, [status.data]);
  // Only what changed goes to the server: rules, rewrites and blocked services have their own
  // pages and stay as they are there.
  const policyPatch = () => {
    const current = global.data ?? {};
    return mergePatch(
      cleanPolicy(current),
      cleanPolicy({ ...policy, rules: current.rules, rewrites: current.rewrites, blocked_services: current.blocked_services }),
    );
  };
  const optionsBody = () => ({
    protection: opts.protection,
    update_interval_hours: opts.update_interval_hours,
    max_list_size_mb: opts.max_list_size_mb,
    stale_after_days: opts.stale_after_days,
    hosts_files: opts.systemHosts ? null : opts.hosts,
    block_firefox_doh: opts.firefox,
    block_icloud_private_relay: opts.icloud,
    catalog_mirrors: opts.catalogMirrors,
  });
  const savePolicy = useMutation({
    mutationFn: async () => {
      const current = global.data ?? {};
      const patch = policyPatch();
      if (Object.keys(patch).length === 0) return current;
      return unwrap(api.PATCH("/filtering/global", { body: patch as never }));
    },
    onSuccess: (data) => {
      qc.setQueryData(["global"], data);
      showSaved();
    },
    onError: showError,
  });
  const saveOpts = useMutation({
    mutationFn: () => unwrap(api.PATCH("/filtering", { body: optionsBody() })),
    onSuccess: (data) => {
      qc.setQueryData(["filtering"], data);
      showSaved();
    },
    onError: showError,
  });
  const modify = can("filtering", "modify");
  return (
    <>
      <PageHeader title={t("Filtering settings")} description={t("Defaults for every client; groups and clients override them.")} />
      <Stack maw={820}>
        <ProtectionCard />
        <Card withBorder padding="lg">
          <Title order={4} mb="sm">
            {t("Lists and hosts files")}
          </Title>
          <Stack>
            <Switch label={t("Protection (the global switch)")} checked={opts.protection} disabled={!modify} onChange={(e) => setOpts({ ...opts, protection: e.currentTarget.checked })} />
            <Group grow>
              <NumberInput label={t("Update lists every (hours)")} description={t("0: only when asked")} min={0} value={opts.update_interval_hours} onChange={(v) => setOpts({ ...opts, update_interval_hours: Number(v) || 0 })} />
              <NumberInput label={t("Largest list (MiB)")} min={1} value={opts.max_list_size_mb} onChange={(v) => setOpts({ ...opts, max_list_size_mb: Number(v) || 1 })} />
            </Group>
            <NumberInput
              label={t("Warn about unchanged lists after (days)")}
              description={t("A downloaded list whose content hasn't changed for this long raises a message; 0: never")}
              min={0}
              max={3650}
              value={opts.stale_after_days}
              onChange={(v) => setOpts({ ...opts, stale_after_days: Number(v) || 0 })}
            />
            <Switch
              label={t("Use catalog mirrors")}
              description={t("A list that is in the catalog is also fetched from the catalog's other address when its own address fails. A list's own mirrors take precedence.")}
              checked={opts.catalogMirrors}
              disabled={!modify}
              onChange={(e) => setOpts({ ...opts, catalogMirrors: e.currentTarget.checked })}
            />
            <Switch label={t("Answer from the system's hosts file")} checked={opts.systemHosts} onChange={(e) => setOpts({ ...opts, systemHosts: e.currentTarget.checked })} />
            {!opts.systemHosts && (
              <ListInput sort label={t("Hosts files")} description={t("Empty: none")} value={opts.hosts} onChange={(hosts) => setOpts({ ...opts, hosts })} />
            )}
            <Switch
              label={t("Keep Firefox on this server")}
              description={t("Answers Firefox's DNS-over-HTTPS canary (use-application-dns.net) NXDOMAIN, so Firefox does not bypass filtering")}
              checked={opts.firefox}
              onChange={(e) => setOpts({ ...opts, firefox: e.currentTarget.checked })}
            />
            <Switch
              label={t("Keep Apple devices on this server")}
              description={t("Answers iCloud Private Relay's names NXDOMAIN, so Safari's traffic is filtered too")}
              checked={opts.icloud}
              onChange={(e) => setOpts({ ...opts, icloud: e.currentTarget.checked })}
            />
            {modify && (
              <Group justify="flex-end">
                <PreviewButton change={() => ({ op: "options", body: optionsBody() })} />
                <Button onClick={() => saveOpts.mutate()} loading={saveOpts.isPending}>
                  {t("Save")}
                </Button>
              </Group>
            )}
          </Stack>
        </Card>
        <Card withBorder padding="lg">
          <Title order={4}>{t("Global settings")}</Title>
          <Text size="sm" c="dimmed" mb="md">
            {t("What applies to clients that are in no group and have no settings of their own.")}
          </Text>
          <PolicyEditor value={policy} onChange={setPolicy} inherits={false} />
          {modify && (
            <Group justify="flex-end" mt="md">
              <PreviewButton change={() => (Object.keys(policyPatch()).length ? { op: "patch_global", patch: policyPatch() as never } : null)} />
              <Button onClick={() => savePolicy.mutate()} loading={savePolicy.isPending}>
                {t("Save")}
              </Button>
            </Group>
          )}
        </Card>
      </Stack>
    </>
  );
}
