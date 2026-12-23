import { tr } from "@/lib/i18n";
import { apiGuard } from "@/lib/auth";
import { chQuery } from "@/lib/argus-queries-export";
import { SEARCH_SETTINGS } from "@/lib/search";
import { buildLogSql, parseLogParams, toLogItem } from "@/lib/shared/log-query";

// GET /api/v1/log — простой журнал событий единой схемы (argus.events) для агентов.
// Параметры: log (source или source_class: ci, k8s, telemetry …), level
// (минимальный: info|low|medium|high|critical → severity ≥ 0|3|5|7|9), actor,
// node, src_ip, action (точные значения), since (длительность 15m/24h/7d, по
// умолчанию 24h, не больше 30d), until (RFC 3339), q (подстрока по object и raw),
// limit (1…1000, по умолчанию 200), format=json|ndjson.
// Ответ: {"items": [{ts, source, source_class, action, outcome, severity, level,
// actor_name, actor_kind, object, node, session_id, src_ip, dst_ip, value, unit,
// attrs}], "count": n}; ndjson — по строке на событие. raw не отдаётся.
// Доступ: сессия консоли или bearer ARGUS_API_TOKEN.
export async function GET(req: Request): Promise<Response> {
  const guard = await apiGuard(req, "default");
  if (guard.response) return guard.response;
  const now = Date.now();
  const parsed = parseLogParams(new URL(req.url).searchParams, now);
  if (!parsed.ok) return Response.json({ error: "invalid_value", detail: parsed.error }, { status: 400 });
  const p = parsed.params;
  const { sql, params } = buildLogSql(p, { fromMs: p.fromMs, toMs: p.toMs });
  try {
    const rows = await chQuery<Record<string, unknown>>(sql, params, SEARCH_SETTINGS);
    const items = rows.map(toLogItem);
    if (p.format === "ndjson") {
      return new Response(items.map((i) => JSON.stringify(i)).join("\n") + (items.length ? "\n" : ""), { headers: { "Content-Type": "application/x-ndjson; charset=utf-8", "Cache-Control": "no-store" } });
    }
    return Response.json({ items, count: items.length }, { headers: { "Cache-Control": "no-store" } });
  } catch (err) {
    console.error("api/v1/log:", err instanceof Error ? err.message : err);
    return Response.json({ error: tr("хранилище недоступно или запрос отклонён") }, { status: 503 });
  }
}
