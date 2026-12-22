import { tr } from "@/lib/i18n";
import { apiGuard } from "@/lib/auth";
import { parseTimeFilter } from "@/lib/shared/filters";
import { clampInt } from "@/lib/shared/limits";
import { clampPage, MAX_QUERY_LEN, parseIndex, search, searchExport, toCsv } from "@/lib/search";
import { wazuhEnabled } from "@/lib/integrations";
import { parseSearchLevel } from "@/lib/shared/page-filters";

// GET /api/search?index=alerts|events&q=...&range=24h (period= — синоним)[&from=&to=][&level_min=&level_max=][&page=N][&format=json|csv|export][&limit=N][&raw=0]
// format=json (по умолчанию): страница результатов + гистограмма + фасеты, как в консоли.
// format=export / csv: до 10 000 строк для отчёта (лимит 5 запросов в минуту).
// Доступ: сессия консоли или bearer ARGUS_API_TOKEN; 60 запросов в минуту.
export async function GET(req: Request): Promise<Response> {
  const u = new URL(req.url);
  const g = (k: string) => u.searchParams.get(k) ?? undefined;
  const format = g("format") ?? "json";
  const isExport = format === "csv" || format === "export";
  const guard = await apiGuard(req, isExport ? "export" : "default");
  if (guard.response) return guard.response;
  // Индекс alerts существует только с модулем Wazuh (ARGUS_INTEGRATION_WAZUH).
  if (g("index") === "alerts" && !wazuhEnabled()) return Response.json({ error: tr("index=alerts недоступен: модуль Wazuh выключен") }, { status: 400 });
  const index = parseIndex(g("index"));
  const level = parseSearchLevel(u.searchParams, index);
  // Окно — тем же парсером, что страница: period — синоним range, несуществующие даты
  // отброшены, границы по порядку, ширина не больше 400 дней, один to — сутки (пресет) до него.
  const time = parseTimeFilter(u.searchParams, { defaultRange: "24h" });
  const input = {
    index,
    q: (g("q") ?? "").slice(0, MAX_QUERY_LEN),
    range: time.range ?? "24h",
    from: time.from,
    to: time.to,
    page: clampPage(g("page")),
    showMuted: g("muted") === "1",
    levelMin: level.min,
    levelMax: level.max,
  };
  if (isExport) {
    const limit = clampInt(g("limit"), 1, 10000, 10000);
    const { rows, error } = await searchExport(input, limit, g("raw") !== "0"); // raw=0 — без исходного JSON (MCP)
    if (error) return Response.json({ error }, { status: 400 });
    // Имя файла с датой и временем выгрузки — две выгрузки за день не перетирают друг друга.
    const name = `argus-${input.index}-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}`;
    if (format === "csv") {
      // toCsv добавляет BOM — Excel открывает кириллицу без диалога импорта.
      return new Response(toCsv(rows), { headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="${name}.csv"` } });
    }
    return Response.json({ query: input, rows, exported_at: new Date().toISOString() }, { headers: { "Content-Disposition": `attachment; filename="${name}.json"` } });
  }
  const res = await search(input);
  return Response.json(res, { status: res.error ? 400 : 200 });
}
