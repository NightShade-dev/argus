import { tr } from "./i18n";
import "server-only";

// Общая часть GET /api/v1/actors/{id} и /report: проверка доступа, разбор
// параметров, сборка отчёта и запись в журнал.
import { apiGuard, type Session } from "./auth";
import { audit } from "./argus-queries";
import { actorReport, getPerson, personAliases } from "./actors";
import { actorApiForbidden } from "./actors-access";
import { parseActorsParams, PERSON_ID_RE, type ActorReport } from "./shared/actors";

export type ActorApiResult = { ok: true; report: ActorReport; session: Session } | { ok: false; response: Response };

export async function actorApi(req: Request, id: string, action: "actor.view" | "actor.export"): Promise<ActorApiResult> {
  // Экспорт — выгрузка ПДн: лимит kind "export".
  const guard = await apiGuard(req, action === "actor.export" ? "export" : "default");
  if (guard.response) return { ok: false, response: guard.response };
  const forbidden = actorApiForbidden(guard.session);
  if (forbidden) return { ok: false, response: forbidden };
  if (!PERSON_ID_RE.test(id)) return { ok: false, response: Response.json({ error: "invalid_value", detail: tr("некорректный person_id") }, { status: 400 }) };
  const parsed = parseActorsParams(new URL(req.url).searchParams);
  if (!parsed.ok) return { ok: false, response: Response.json({ error: "invalid_value", detail: parsed.error }, { status: 400 }) };
  const { range, limit } = parsed.params;
  try {
    const [person, aliases] = await Promise.all([getPerson(id), personAliases(id)]);
    if (!person) return { ok: false, response: Response.json({ error: tr("не найден") }, { status: 404 }) };
    // Сначала журнал действий: без записи о просмотре данные не читаются.
    await audit(guard.session.user, action, id, range, { strict: true });
    const report = await actorReport(person, aliases, range, limit);
    return { ok: true, report, session: guard.session };
  } catch (err) {
    console.error(`api/v1/actors/[id] ${action}:`, err instanceof Error ? err.message : err);
    const msg = err instanceof Error && err.message.startsWith(tr("журнал действий")) ? err.message : tr("хранилище недоступно или запрос отклонён");
    return { ok: false, response: Response.json({ error: msg }, { status: 503 }) };
  }
}
