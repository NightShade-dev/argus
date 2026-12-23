import { tr } from "@/lib/i18n";
import { notFound } from "next/navigation";
import { RotateCw } from "lucide-react";
import { PageHeader, Panel } from "@/components/console/panel";
import { ServiceUnavailable } from "@/components/console/service-unavailable";
import { RuleFileEditor } from "@/components/console/manage-forms";
import { ConfirmActionForm } from "@/components/console/action-form";
import { Button } from "@/components/ui/button";
import { restartManagerAction } from "@/lib/manage-actions";
import { getRuleFile, WazuhApiError } from "@/lib/wazuh-api";
import { requirePageSession } from "@/lib/auth";
import { RULE_FILE_RE } from "@/lib/shared/wazuh-names";

export const dynamic = "force-dynamic";
export const metadata = { title: tr("Файл правил") };

const RULE_TEMPLATE = tr("<group name=\"local,\">\n  <!-- Свои правила: id 100000–120000 зарезервированы под кастомные -->\n  <rule id=\"100001\" level=\"5\">\n    <if_sid>5716</if_sid>\n    <description>Пример: переопределение уровня для sshd</description>\n  </rule>\n</group>\n");

export default async function RuleFilePage({
  params,
  searchParams,
}: PageProps<"/wazuh/manage/rules/[file]">) {
  const session = await requirePageSession();
  const isAdmin = session.role === "admin";
  const { file } = await params;
  const isNew = (await searchParams).new === "1";
  const filename = decodeURIComponent(file);
  // Та же регулярка, что при сохранении: путь к файлу менеджера не собирается из произвольной строки.
  if (!RULE_FILE_RE.test(filename)) notFound();

  let xml = RULE_TEMPLATE;
  let error: string | null = null;
  let existedAlready = false;
  try {
    // И для «нового» файла проверяем существование: сохранение идёт с
    // overwrite=true, и совпадение имени с существующим файлом молча
    // затёрло бы его — вместо шаблона открываем реальное содержимое.
    xml = await getRuleFile(filename);
    existedAlready = isNew;
  } catch (err) {
    if (err instanceof WazuhApiError && err.status === 404) {
      // Новый файл может открыть только администратор; остальным — 404.
      if (!isAdmin) notFound();
      xml = RULE_TEMPLATE;
    } else {
      error = err instanceof Error ? err.message : String(err);
      console.error("manage/rules/[file]:", error);
    }
  }

  return (
    <>
      <PageHeader
        title={<span className="font-mono">{filename}</span>}
        back={{ href: "/wazuh/manage/rules", label: tr("Правила Wazuh") }}
        actions={
          isAdmin && !error ? (
            <ConfirmActionForm
              action={restartManagerAction}
              title={tr("Перезапустить менеджер Wazuh?")}
              description={tr("Обработка событий прервётся на время перезапуска. Перед этим убедитесь, что проверка после сохранения прошла.")}
              confirmLabel={tr("Перезапустить")}
              successText={tr("Менеджер перезапускается")}
            >
              <Button type="submit" variant="secondary" size="sm">
                <RotateCw strokeWidth={1.5} />
                {tr("Перезапустить менеджер")}
              </Button>
            </ConfirmActionForm>
          ) : undefined
        }
      />

      {error ? (
        <ServiceUnavailable service="wazuh" what={tr("файл правил")} reason={error} />
      ) : (
        <Panel
          label={tr("Редактор · etc/rules/{0}", filename)}
          meta={isAdmin ? tr("сохранение → проверка менеджером → перезапуск") : tr("только чтение — редактирует администратор")}
        >
          {existedAlready && (
            <p className="mb-4 text-sm text-[var(--status-warn)]">
              {tr("Файл с таким именем уже существует — открыто его текущее содержимое.")}
            </p>
          )}
          <RuleFileEditor filename={filename} initialXml={xml} readOnly={!isAdmin} />
        </Panel>
      )}
    </>
  );
}
