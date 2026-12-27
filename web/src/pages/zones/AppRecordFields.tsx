import { Alert, Group, Select, Textarea } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";

/** APP record data in zone file form: "App Name" "Class.Path" base64(data) or "-". */
export function appRdata(app: string, classPath: string, data: string): string {
  const q = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  const bytes = new TextEncoder().encode(data);
  let bin = "";
  bytes.forEach((b) => (bin += String.fromCharCode(b)));
  return `${q(app)} ${q(classPath)} ${data ? btoa(bin) : "-"}`;
}

/** App, class and data fields for an APP record; reports the record data through `onChange`. */
export function AppRecordFields({ initial, onChange }: { initial?: { appName?: string; classPath?: string; data?: string }; onChange: (rdata: string) => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => unwrap(api.GET("/apps")), enabled: can("apps") });
  const [app, setApp] = useState<string | null>(initial?.appName ?? null);
  const [cls, setCls] = useState<string | null>(initial?.classPath ?? null);
  const [data, setData] = useState(initial?.data ?? "");
  const usable = (apps.data ?? []).filter((a) => a.installed && a.classes.some((c) => c.kinds.includes("app_record")));
  const classes = usable.find((a) => a.name === app)?.classes.filter((c) => c.kinds.includes("app_record")) ?? [];

  useEffect(() => {
    onChange(app && cls ? appRdata(app, cls, data) : "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [app, cls, data]);

  const pickApp = (v: string | null) => {
    setApp(v);
    const first = usable.find((a) => a.name === v)?.classes.find((c) => c.kinds.includes("app_record"));
    setCls(first?.class_path ?? null);
    if (!data && first?.record_data_template) setData(first.record_data_template);
  };
  const pickClass = (v: string | null) => {
    setCls(v);
    const c = classes.find((x) => x.class_path === v);
    if (!data && c?.record_data_template) setData(c.record_data_template);
  };

  return (
    <>
      {apps.isSuccess && usable.length === 0 && <Alert color="yellow">{t("No installed app answers APP records. Install one under Apps first.")}</Alert>}
      <Group grow align="flex-start">
        <Select label={t("App")} data={[...new Set([...usable.map((a) => a.name), ...(app ? [app] : [])])]} value={app} onChange={pickApp} searchable allowDeselect={false} />
        <Select label={t("Class")} data={[...new Set([...classes.map((c) => c.class_path), ...(cls ? [cls] : [])])]} value={cls} onChange={pickClass} allowDeselect={false} />
      </Group>
      <Textarea label={t("Record data")} description={t("Passed to the app as it is (usually JSON)")} autosize minRows={3} styles={{ input: { fontFamily: "monospace" } }} value={data} onChange={(e) => setData(e.currentTarget.value)} />
    </>
  );
}
