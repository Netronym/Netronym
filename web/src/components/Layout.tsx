import { ActionIcon, AppShell, Badge, Burger, Group, Indicator, Menu, NavLink, ScrollArea, Text, Tooltip, useComputedColorScheme, useMantineColorScheme } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import {
  IconBan, IconBell, IconChecklist, IconHelpCircle, IconDashboard, IconDatabaseExport, IconDevices, IconListCheck, IconLogout, IconMoon, IconRoute,
  IconSearch, IconServer, IconSettings, IconShieldCheck, IconSitemap, IconSun, IconTerminal2, IconUser, IconUsersGroup,
  IconAlertTriangle, IconChartTreemap, IconDatabase, IconLock, IconUsers, IconKey, IconPlugConnected, IconTopologyStar3, IconListSearch, IconFileText, IconNetwork, IconHistory, IconActivityHeartbeat,
} from "@tabler/icons-react";
import { useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { NavLink as RouterLink, Outlet, useLocation, useNavigate } from "react-router";
import { api, BASE_PATH } from "../api/client";
import { useAuth } from "../auth";
import { Logo } from "./Logo";
import { useOpenAnomalies } from "./anomalies";
import { useMessages } from "./Messages";

interface Item {
  to: string;
  label: string;
  icon: typeof IconDashboard;
}

/** The number of server messages that need attention, linking to the notifications page. */
function MessagesIndicator() {
  const { t } = useTranslation();
  const messages = useMessages();
  const list = messages.data ?? [];
  if (list.length === 0) return null;
  const worst = list[0]?.level === "error" ? "red" : list[0]?.level === "warning" ? "orange" : "blue";
  return (
    <Tooltip label={list.length > 5 ? [...list.slice(0, 5).map((m) => m.text), t("and {{n}} more", { n: list.length - 5 })].join("\n") : list.map((m) => m.text).join("\n")} multiline maw={400} style={{ whiteSpace: "pre-line" }}>
      <Indicator label={list.length} size={16} color={worst}>
        <ActionIcon component={RouterLink} to="/notifications" variant="default" size="lg" aria-label={t("{{n}} messages", { n: list.length })}>
          <IconBell size={18} />
        </ActionIcon>
      </Indicator>
    </Tooltip>
  );
}

export function Layout() {
  const { t } = useTranslation();
  const [opened, { toggle, close }] = useDisclosure();
  const { setColorScheme } = useMantineColorScheme();
  // The scheme in effect: "auto" follows the system, so the stored setting alone can't tell.
  const colorScheme = useComputedColorScheme("light", { getInitialValueInEffect: true });
  const { session, can } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const qc = useQueryClient();

  const filtering: Item[] = [
    { to: "/filtering/rules", label: t("Custom rules"), icon: IconChecklist },
    { to: "/filtering/lists", label: t("Filter lists"), icon: IconListCheck },
    { to: "/filtering/rewrites", label: t("DNS rewrites"), icon: IconRoute },
    { to: "/filtering/clients", label: t("Clients"), icon: IconDevices },
    { to: "/filtering/groups", label: t("Groups"), icon: IconUsersGroup },
    { to: "/filtering/services", label: t("Blocked services"), icon: IconBan },
    { to: "/filtering/check", label: t("Check a name"), icon: IconSearch },
    { to: "/filtering/settings", label: t("Filtering settings"), icon: IconSettings },
  ];

  const logout = async () => {
    await api.DELETE("/session");
    // A fresh page load: nothing of this user stays in memory, and the next login starts at
    // the dashboard rather than this page.
    qc.clear();
    window.location.replace(`${BASE_PATH}/login`);
  };

  const open = useOpenAnomalies(can("logs")).data ?? 0;
  const link = (item: Item, badge?: number) => (
    <NavLink
      key={item.to}
      component={RouterLink}
      to={item.to}
      label={item.label}
      leftSection={<item.icon size={18} stroke={1.6} />}
      rightSection={
        badge ? (
          <Badge size="sm" circle color="orange" data-testid="anomalies-badge" aria-label={t("{{n}} open", { n: badge })}>
            {badge}
          </Badge>
        ) : undefined
      }
      active={location.pathname === item.to || (item.to === "/zones" && location.pathname.startsWith("/zones/"))}
      onClick={close}
    />
  );

  return (
    <AppShell
      header={{ height: 56 }}
      navbar={{ width: 250, breakpoint: "sm", collapsed: { mobile: !opened } }}
      padding="md"
    >
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="sm">
            <Burger opened={opened} onClick={toggle} hiddenFrom="sm" size="sm" aria-label={t("Menu")} />
            <Logo />
          </Group>
          <Group gap="xs">
            <MessagesIndicator />
            <Tooltip label={colorScheme === "dark" ? t("Light theme") : t("Dark theme")}>
              <ActionIcon
                variant="default"
                size="lg"
                aria-label={t("Toggle color scheme")}
                onClick={() => setColorScheme(colorScheme === "dark" ? "light" : "dark")}
              >
                {colorScheme === "dark" ? <IconSun size={18} /> : <IconMoon size={18} />}
              </ActionIcon>
            </Tooltip>
            <Menu position="bottom-end" withinPortal>
              <Menu.Target>
                <ActionIcon variant="default" size="lg" aria-label={t("Account")}>
                  <IconUser size={18} />
                </ActionIcon>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Label>{session?.display_name}</Menu.Label>
                <Menu.Item leftSection={<IconUser size={16} />} onClick={() => navigate("/account")}>
                  {t("Account and API tokens")}
                </Menu.Item>
                <Menu.Item leftSection={<IconLogout size={16} />} color="red" onClick={logout}>
                  {t("Log out")}
                </Menu.Item>
              </Menu.Dropdown>
            </Menu>
          </Group>
        </Group>
      </AppShell.Header>
      <AppShell.Navbar p="xs">
        <ScrollArea>
          {link({ to: "/", label: t("Dashboard"), icon: IconDashboard })}
          {can("dashboard") && link({ to: "/visuals", label: t("Visuals"), icon: IconChartTreemap })}
          {can("logs") && link({ to: "/querylog", label: t("Query log"), icon: IconListSearch })}
          {can("logs") && link({ to: "/anomalies", label: t("Unusual activity"), icon: IconAlertTriangle }, open)}
          {can("zones") && link({ to: "/zones", label: t("Zones"), icon: IconSitemap })}
          {can("filtering") && (
            <>
              <Text size="xs" fw={600} c="dimmed" tt="uppercase" px="sm" mt="md" mb={4}>
                <Group gap={6}>
                  <IconShieldCheck size={14} />
                  {t("Filtering")}
                </Group>
              </Text>
              {filtering.map((item) => link(item))}
            </>
          )}
          <Text size="xs" fw={600} c="dimmed" tt="uppercase" px="sm" mt="md" mb={4}>
            <Group gap={6}>
              <IconServer size={14} />
              {t("Server")}
            </Group>
          </Text>
          {can("settings") && link({ to: "/settings", label: t("Settings"), icon: IconSettings })}
          {can("settings") && link({ to: "/settings/backup", label: t("Backup and import"), icon: IconDatabaseExport })}
          {can("cache") && link({ to: "/cache", label: t("Cache"), icon: IconDatabase })}
          {link({ to: "/setup-guide", label: t("Setup guide"), icon: IconHelpCircle })}
          {can("dhcp") && link({ to: "/dhcp", label: t("DHCP"), icon: IconNetwork })}
          {can("dns_client") && link({ to: "/tools/dns-client", label: t("DNS client"), icon: IconTerminal2 })}
          {can("settings") && link({ to: "/system", label: t("System"), icon: IconActivityHeartbeat })}
          {can("logs") && link({ to: "/logs", label: t("Server log"), icon: IconFileText })}
          {can("administration") && (
            <>
              <Text size="xs" fw={600} c="dimmed" tt="uppercase" px="sm" mt="md" mb={4}>
                <Group gap={6}>
                  <IconLock size={14} />
                  {t("Administration")}
                </Group>
              </Text>
              {link({ to: "/admin/users", label: t("Users"), icon: IconUsers })}
              {link({ to: "/admin/roles", label: t("Roles"), icon: IconKey })}
              {link({ to: "/admin/sessions", label: t("Sessions"), icon: IconPlugConnected })}
              {link({ to: "/admin/audit", label: t("Change history"), icon: IconHistory })}
              {link({ to: "/admin/cluster", label: t("Cluster"), icon: IconTopologyStar3 })}
            </>
          )}
        </ScrollArea>
      </AppShell.Navbar>
      <AppShell.Main>
        <Outlet />
      </AppShell.Main>
    </AppShell>
  );
}
