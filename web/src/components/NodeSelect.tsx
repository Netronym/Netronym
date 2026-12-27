// In a cluster: whose dashboard or query log to show (this node, another node, or all).
import { Select } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../api/client";

/** The cluster's nodes; empty outside a cluster. */
export function useClusterNodes() {
  return useQuery({ queryKey: ["cluster-nodes"], queryFn: () => unwrap(api.GET("/cluster/nodes")), staleTime: 60_000 });
}

/** "" is this node, "cluster" every node, else a node's name. Hidden outside a cluster. */
export function NodeSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { t } = useTranslation();
  const nodes = useClusterNodes();
  if (!nodes.data?.length) return null;
  return (
    <Select
      size="xs"
      w={220}
      aria-label={t("Node")}
      allowDeselect={false}
      value={value}
      onChange={(v) => onChange(v ?? "")}
      data={[
        { value: "", label: t("This node") },
        { value: "cluster", label: t("Whole cluster") },
        ...nodes.data.filter((n) => !n.is_self).map((n) => ({ value: n.name, label: n.name })),
      ]}
    />
  );
}
