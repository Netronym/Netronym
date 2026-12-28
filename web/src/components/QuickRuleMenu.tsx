// Block or unblock a name in one click (the query log's and dashboard's row actions).
import { ActionIcon, Menu } from "@mantine/core";
import { IconBan, IconCircleCheck, IconDots, IconFilter, IconListSearch, IconUserPlus, IconUserX } from "@tabler/icons-react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router";
import { api, unwrap } from "../api/client";
import { useAuth } from "../auth";
import { showError, showSaved } from "./util";

type Target = { client?: string; group?: string };

export function useQuickRule() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (v: { domain: string; block: boolean } & Target) =>
      unwrap(api.POST("/filtering/rules/quick", { body: { domain: v.domain, action: v.block ? "block" : "unblock", client: v.client ?? null, group: v.group ?? null } })),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["rules"] });
      void qc.invalidateQueries({ queryKey: ["clients"] });
      void qc.invalidateQueries({ queryKey: ["groups"] });
      showSaved(r.added ? t("Added {{rule}}", { rule: r.added }) : r.removed ? t("Removed {{rule}}", { rule: r.removed }) : t("No change needed"));
    },
    onError: showError,
  });
}

/** The actions for one name (and, in the query log, one client). */
export function QuickRuleMenu({
  domain,
  blocked,
  client,
  clientName,
  persistentClient,
  group,
  onFilter,
}: {
  domain: string;
  blocked: boolean;
  /** The client's address. */
  client?: string;
  clientName?: string | null;
  /** Whether `clientName` is a configured client. */
  persistentClient?: boolean;
  group?: string | null;
  /** Narrows the list to the name. */
  onFilter?: () => void;
}) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const navigate = useNavigate();
  const quick = useQuickRule();
  const qc = useQueryClient();
  const disallow = useMutation({
    mutationFn: async (ip: string) => {
      const s = (await unwrap(api.GET("/settings"))) as { access?: { disallowed_clients?: string[] } };
      const list = s.access?.disallowed_clients ?? [];
      if (list.includes(ip)) return;
      await unwrap(api.PATCH("/settings", { body: { access: { disallowed_clients: [...list, ip] } } as never }));
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["settings"] });
      showSaved(t("Requests from {{client}} are now dropped", { client }));
    },
    onError: showError,
  });
  const modify = can("filtering", "modify");
  const label = blocked ? t("Unblock {{name}}", { name: domain }) : t("Block {{name}}", { name: domain });
  const icon = blocked ? <IconCircleCheck size={16} /> : <IconBan size={16} />;
  const run = (target: Target) => quick.mutate({ domain, block: !blocked, ...target });
  return (
    <Menu position="bottom-end" withinPortal>
      <Menu.Target>
        <ActionIcon variant="subtle" color="gray" aria-label={t("Actions for {{name}}", { name: domain })}>
          <IconDots size={16} />
        </ActionIcon>
      </Menu.Target>
      <Menu.Dropdown>
        {modify && (
          <>
            <Menu.Label>{domain}</Menu.Label>
            <Menu.Item leftSection={icon} onClick={() => run({})}>
              {label}
            </Menu.Item>
            {group && (
              <Menu.Item leftSection={icon} onClick={() => run({ group })}>
                {blocked ? t("Unblock for group {{group}}", { group }) : t("Block for group {{group}}", { group })}
              </Menu.Item>
            )}
            {persistentClient && clientName && (
              <Menu.Item leftSection={icon} onClick={() => run({ client: clientName })}>
                {blocked ? t("Unblock for client {{client}}", { client: clientName }) : t("Block for client {{client}}", { client: clientName })}
              </Menu.Item>
            )}
          </>
        )}
        {can("filtering") && (
          <Menu.Item
            leftSection={<IconListSearch size={16} />}
            onClick={() => void navigate(`/filtering/check?name=${encodeURIComponent(domain.replace(/\.$/, ""))}${client ? `&client=${encodeURIComponent(client)}` : ""}`)}
          >
            {t("Why? (which rule and lists)")}
          </Menu.Item>
        )}
        {onFilter && (
          <Menu.Item leftSection={<IconFilter size={16} />} onClick={onFilter}>
            {t("Show only this name")}
          </Menu.Item>
        )}
        {client && (modify || can("settings", "modify")) && (
          <>
            <Menu.Divider />
            <Menu.Label>{clientName ?? client}</Menu.Label>
            {modify && !persistentClient && (
              <Menu.Item
                leftSection={<IconUserPlus size={16} />}
                onClick={() => void navigate(`/filtering/clients?add=${encodeURIComponent(client)}${clientName ? `&name=${encodeURIComponent(clientName)}` : ""}`)}
              >
                {t("Add as a client")}
              </Menu.Item>
            )}
            {can("settings", "modify") && (
              <Menu.Item leftSection={<IconUserX size={16} />} color="red" onClick={() => disallow.mutate(client)}>
                {t("Drop requests from {{client}}", { client })}
              </Menu.Item>
            )}
          </>
        )}
      </Menu.Dropdown>
    </Menu>
  );
}
