import { Button } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { ScheduleEditor } from "../../components/PolicyEditor";
import { PreviewButton } from "../../components/PreviewButton";
import { ServicePicker } from "../../components/ServicePicker";
import { mergePatch } from "../../components/patch";
import { showError, showSaved } from "../../components/util";
import { CustomServices } from "./CustomServices";

type Blocked = Schemas["BlockedServices"] & { ids: string[] };

/** The services blocked for every client (groups and clients choose their own on their pages). */
export function ServicesPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const global = useQuery({ queryKey: ["global"], queryFn: () => unwrap(api.GET("/filtering/global")) });
  const [blocked, setBlocked] = useState<Blocked>({ ids: [] });
  useEffect(() => {
    if (global.data) setBlocked({ ...global.data.blocked_services, ids: global.data.blocked_services?.ids ?? [] });
  }, [global.data]);
  const savePatch = () => {
    const g = global.data ?? {};
    return mergePatch(g, { ...g, blocked_services: blocked.ids.length ? blocked : null });
  };
  const save = useMutation({
    mutationFn: () => unwrap(api.PATCH("/filtering/global", { body: savePatch() as never })),
    onSuccess: (data) => {
      qc.setQueryData(["global"], data);
      showSaved();
    },
    onError: showError,
  });
  const saved: Blocked = { ...global.data?.blocked_services, ids: global.data?.blocked_services?.ids ?? [] };
  const dirty = JSON.stringify({ ...saved, ids: [...saved.ids].sort() }) !== JSON.stringify({ ...blocked, ids: [...blocked.ids].sort() });
  const modify = can("filtering", "modify");
  return (
    <>
      <PageHeader
        title={t("Blocked services")}
        description={t("Block whole services for every client. Groups and clients can block others, and pause blocking on a schedule.")}
        actions={
          modify && (
            <>
              <PreviewButton disabled={!dirty} change={() => ({ op: "patch_global", patch: savePatch() as never })} />
              <Button onClick={() => save.mutate()} loading={save.isPending} disabled={!dirty}>
                {t("Save")}
              </Button>
            </>
          )
        }
      />
      <ServicePicker value={blocked.ids} onChange={(ids) => setBlocked({ ...blocked, ids })} disabled={!modify} />
      {blocked.ids.length > 0 && (
        <div style={{ marginTop: "var(--mantine-spacing-md)" }}>
          <ScheduleEditor value={blocked.pause ?? null} onChange={(pause) => setBlocked({ ...blocked, pause })} />
        </div>
      )}
      <CustomServices disabled={!modify} />
    </>
  );
}
