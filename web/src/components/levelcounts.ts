import { useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../api/client";
import { useAuth } from "../auth";

/** Queries and blocked queries of the last 24 hours per persistent client and per group, by id. */
export function useLevelCounts() {
  const { can } = useAuth();
  return useQuery({
    queryKey: ["stats-clients"],
    queryFn: () => unwrap(api.GET("/stats/clients", { params: { query: { span: "day" } } })),
    enabled: can("dashboard"),
    refetchInterval: 60_000,
  });
}
