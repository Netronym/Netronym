import { createContext, useContext, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, unwrap, type Schemas } from "./api/client";

type Section = "dashboard" | "zones" | "cache" | "filtering" | "apps" | "dns_client" | "settings" | "dhcp" | "administration" | "logs";
type Access = "view" | "modify" | "delete";

interface AuthState {
  status?: Schemas["Status"];
  session?: Schemas["SessionInfo"] | null;
  loading: boolean;
  can: (section: Section, access?: Access) => boolean;
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ["status"], queryFn: () => unwrap(api.GET("/status")) });
  const session = useQuery({
    queryKey: ["session"],
    queryFn: async () => {
      const { data, response } = await api.GET("/session");
      return response.status === 401 ? null : (data ?? null);
    },
    retry: false,
  });
  const permissions = (session.data?.permissions ?? {}) as Record<string, Access[]>;
  const value: AuthState = {
    status: status.data,
    session: session.data,
    loading: status.isLoading || session.isLoading,
    can: (section, access = "view") => permissions[section]?.includes(access) ?? false,
    refresh: async () => {
      await qc.invalidateQueries({ queryKey: ["status"] });
      await qc.invalidateQueries({ queryKey: ["session"] });
    },
  };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(AuthContext);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
