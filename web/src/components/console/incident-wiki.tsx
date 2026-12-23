import { tr } from "@/lib/i18n";
import { NotebookPen } from "lucide-react";
import { MarkdownBody } from "@/components/console/markdown-body";
import { CommentForm } from "@/components/console/incident-status-form";
import { ReanalyzeButton } from "@/components/console/reanalyze-button";
import { Empty, Panel } from "@/components/console/panel";

/**
 * Досье в карточке: выводы модели, заметка автоматики и записи команды (markdown — вид console
 * из incidentMarkdown: без шапки документа и пустых разделов). Экспорт —
 * в меню шапки карточки. Переразбор моделью в слепом разборе не предлагается:
 * его результат всё равно скрыт до завершения.
 */
export function IncidentWiki({ id, markdown, canEdit, blind = false, hasAnalysis = false }: {
  id: string; markdown: string; canEdit: boolean; blind?: boolean; hasAnalysis?: boolean;
}) {
  const empty = markdown.trim() === "";
  const form = canEdit && <CommentForm incidentId={id} />;
  return <Panel label={tr("Досье")} meta={tr("выводы модели и записи команды")}>
    {form && !hasAnalysis && <div className="mb-5">{form}</div>}
    {empty
      ? <Empty icon={NotebookPen} title={tr("Записей пока нет")} hint={tr("Здесь появятся выводы модели и записи команды по этому инциденту.")} />
      : <div id={hasAnalysis ? "analysis" : undefined} className="scroll-mt-4">
          <MarkdownBody linkIps className="c-well max-h-[75vh] overflow-auto p-4 text-sm leading-relaxed [overflow-wrap:anywhere] [&>h3:first-child]:mt-0 [&>h3:first-child]:border-0 [&>h3:first-child]:pt-0" label={tr("Досье в Markdown")}>{markdown}</MarkdownBody>
        </div>}
    {form && hasAnalysis && <div className="mt-5">{form}</div>}
    {canEdit && !blind && <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-border pt-4"><ReanalyzeButton incidentId={id} /></div>}
  </Panel>;
}
