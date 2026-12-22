import { tr } from "@/lib/i18n";
import Link from "@/components/console/link";
import { Trash2 } from "lucide-react";
import { Empty, PageHeader, Panel } from "@/components/console/panel";
import { ServiceUnavailable } from "@/components/console/service-unavailable";
import { fmtNum } from "@/lib/shared/time";
import { GroupCreateForm } from "@/components/console/manage-forms";
import { ConfirmActionForm } from "@/components/console/action-form";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { deleteGroupAction } from "@/lib/manage-actions";
import { listGroups, type WzGroup } from "@/lib/wazuh-api";
import { requirePageSession, ROLE_RANK } from "@/lib/auth";

export const dynamic = "force-dynamic";
export const metadata = { title: tr("Группы агентов") };

export default async function GroupsPage() {
  const session = await requirePageSession();
  const canEdit = ROLE_RANK[session.role] >= ROLE_RANK.analyst;
  const isAdmin = session.role === "admin";
  let groups: WzGroup[] = [];
  let error: string | null = null;
  try {
    groups = await listGroups();
  } catch (err) {
    error = err instanceof Error ? err.message : String(err);
    console.error("manage/groups:", error);
  }

  return (
    <>
      <PageHeader
        title={tr("Группы агентов")}
        back={{ href: "/wazuh/manage", label: tr("Управление Wazuh") }}
        subtitle={tr("Настройки группы применяются ко всем её агентам при следующем подключении.")}
      />

      {error ? (
        <ServiceUnavailable service="wazuh" what={tr("список групп")} reason={error} />
      ) : (
        <Panel label={tr("Группы · {0}", fmtNum(groups.length))} meta={!canEdit ? tr("только чтение") : isAdmin ? undefined : tr("удаление — администратор")}>
          {canEdit && (
            <div className="mb-6">
              <GroupCreateForm />
            </div>
          )}
          {groups.length === 0 ? (
            <Empty title={tr("Групп пока нет")} hint={canEdit ? tr("Создайте первую, например «webservers».") : tr("Группы создаёт аналитик или администратор.")} />
          ) : (
          <div className="c-well overflow-x-auto p-2">
            <Table>
              <TableHeader>
                <TableRow className="border-border/60">
                  <TableHead className="c-label">{tr("Группа")}</TableHead>
                  <TableHead className="c-label text-right">{tr("Агентов")}</TableHead>
                  <TableHead className="c-label">{tr("Настройки")}</TableHead>
                  {isAdmin && <TableHead className="c-label text-right">{tr("Действия")}</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {groups.map((g) => (
                  <TableRow key={g.name} className="border-border/40">
                    <TableCell>
                      <Link
                        href={`/wazuh/manage/groups/${encodeURIComponent(g.name)}`}
                        className="font-mono text-sm text-[var(--ring)] hover:underline"
                        title={g.configSum ? tr("Контрольная сумма настроек: {0}", g.configSum) : undefined}
                      >
                        {g.name}
                      </Link>
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs">{fmtNum(g.count ?? 0)}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {g.configSum ? tr("заданы") : tr("не заданы")}
                    </TableCell>
                    {isAdmin && (
                      <TableCell className="text-right">
                        {g.name !== "default" && (
                          <ConfirmActionForm
                            action={deleteGroupAction}
                            title={tr("Удалить группу «{0}»?", g.name)}
                            description={tr("Её агенты вернутся в группу default, настройки группы будут удалены.")}
                            confirmLabel={tr("Удалить")}
                            successText={tr("Группа {0} удалена", g.name)}
                            className="inline-block text-left"
                          >
                            <input type="hidden" name="name" value={g.name} />
                            <Button
                              type="submit"
                              variant="ghost"
                              size="icon"
                              title={tr("Удалить группу {0} (агенты вернутся в default)", g.name)}
                            >
                              <Trash2 strokeWidth={1.5} />
                              <span className="sr-only">{tr("Удалить группу")}</span>
                            </Button>
                          </ConfirmActionForm>
                        )}
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
          )}
        </Panel>
      )}
    </>
  );
}
