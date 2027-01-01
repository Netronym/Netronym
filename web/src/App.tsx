import { Center, Loader } from "@mantine/core";
import { lazy, Suspense, type ReactNode } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router";
import { useAuth } from "./auth";
import { Layout } from "./components/Layout";
import { LoginPage } from "./pages/LoginPage";
import { SetupPage } from "./pages/SetupPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DhcpPage } from "./pages/DhcpPage";
import { CachePage } from "./pages/CachePage";
import { SetupGuidePage } from "./pages/SetupGuidePage";
import { QueryLogPage } from "./pages/QueryLogPage";
import { AnomaliesPage } from "./pages/AnomaliesPage";
import { ServerLogPage } from "./pages/ServerLogPage";
import { SystemPage } from "./pages/SystemPage";
import { AccountPage } from "./pages/AccountPage";
import { RulesPage } from "./pages/filtering/RulesPage";
import { ListsPage } from "./pages/filtering/ListsPage";
import { RewritesPage } from "./pages/filtering/RewritesPage";
import { ClientsPage } from "./pages/filtering/ClientsPage";
import { GroupsPage } from "./pages/filtering/GroupsPage";
import { ServicesPage } from "./pages/filtering/ServicesPage";
import { NotificationsPage } from "./pages/NotificationsPage";
import { CheckPage } from "./pages/filtering/CheckPage";
import { FilterSettingsPage } from "./pages/filtering/FilterSettingsPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { ZonesPage } from "./pages/zones/ZonesPage";
import { ZonePage } from "./pages/zones/ZonePage";
import { SettingsPage } from "./pages/settings/SettingsPage";
import { BackupPage } from "./pages/settings/BackupPage";
import { DnsClientPage } from "./pages/DnsClientPage";
import { UsersPage } from "./pages/admin/UsersPage";
import { RolesPage } from "./pages/admin/RolesPage";
import { SessionsPage } from "./pages/admin/SessionsPage";
import { ClusterPage } from "./pages/admin/ClusterPage";
import { AuditPage } from "./pages/admin/AuditPage";

// The visuals bring their own charts (Sankey, treemap, matrix): loaded when first opened.
const VisualsPage = lazy(() => import("./pages/VisualsPage").then((m) => ({ default: m.VisualsPage })));
const DevicePage = lazy(() => import("./pages/DevicePage").then((m) => ({ default: m.DevicePage })));
const WallPage = lazy(() => import("./pages/WallPage").then((m) => ({ default: m.WallPage })));

function Lazy({ children }: { children: ReactNode }) {
  return (
    <Suspense
      fallback={
        <Center h="50vh">
          <Loader />
        </Center>
      }
    >
      {children}
    </Suspense>
  );
}

/** Where a login goes back to: the page the user was sent away from. */
function returnTo(state: unknown): string {
  const from = (state as { from?: string } | null)?.from;
  return from && from !== "/login" && from !== "/setup" ? from : "/";
}

export function App() {
  const { status, session, loading } = useAuth();
  const location = useLocation();
  if (loading) {
    return (
      <Center h="100vh">
        <Loader />
      </Center>
    );
  }
  if (status?.setup_required) {
    return (
      <Routes>
        <Route path="/setup" element={<SetupPage />} />
        <Route path="*" element={<Navigate to="/setup" replace />} />
      </Routes>
    );
  }
  if (!session) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace state={{ from: location.pathname }} />} />
      </Routes>
    );
  }
  return (
    <Routes>
      <Route
        path="wall"
        element={
          <Lazy>
            <WallPage />
          </Lazy>
        }
      />
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        <Route
          path="visuals"
          element={
            <Lazy>
              <VisualsPage />
            </Lazy>
          }
        />
        <Route
          path="devices/:client"
          element={
            <Lazy>
              <DevicePage />
            </Lazy>
          }
        />
        <Route path="querylog" element={<QueryLogPage />} />
        <Route path="anomalies" element={<AnomaliesPage />} />
        <Route path="system" element={<SystemPage />} />
        <Route path="logs" element={<ServerLogPage />} />
        <Route path="notifications" element={<NotificationsPage />} />
        <Route path="dhcp" element={<DhcpPage />} />
        <Route path="cache" element={<CachePage />} />
        <Route path="setup-guide" element={<SetupGuidePage />} />
        <Route path="filtering/rules" element={<RulesPage />} />
        <Route path="filtering/lists" element={<ListsPage />} />
        <Route path="filtering/rewrites" element={<RewritesPage />} />
        <Route path="filtering/clients" element={<ClientsPage />} />
        <Route path="filtering/groups" element={<GroupsPage />} />
        <Route path="filtering/services" element={<ServicesPage />} />
        <Route path="filtering/check" element={<CheckPage />} />
        <Route path="filtering/settings" element={<FilterSettingsPage />} />
        <Route path="zones" element={<ZonesPage />} />
        <Route path="zones/:zone" element={<ZonePage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="settings/backup" element={<BackupPage />} />
        <Route path="tools/dns-client" element={<DnsClientPage />} />
        <Route path="admin/users" element={<UsersPage />} />
        <Route path="admin/roles" element={<RolesPage />} />
        <Route path="admin/sessions" element={<SessionsPage />} />
        <Route path="admin/audit" element={<AuditPage />} />
        <Route path="admin/cluster" element={<ClusterPage />} />
        <Route path="account" element={<AccountPage />} />
        <Route path="login" element={<Navigate to={returnTo(location.state)} replace />} />
        <Route path="setup" element={<Navigate to="/" replace />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
