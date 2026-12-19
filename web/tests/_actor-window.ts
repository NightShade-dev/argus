// Окно запроса строк субъекта (actorHourlyInput) по его параметрам: при неполных часах
// на краях — ri_from/ri_to (границы окна), иначе — полные часы из events (ri_uf/ri_ut,
// мс) и из свёртка (ri_rf/ri_rt, с).
import { chTs } from "../src/lib/shared/log-query";

export function activityWindow(p: URLSearchParams): [string | null, string | null] {
  if (p.get("param_ri_from")) return [p.get("param_ri_from"), p.get("param_ri_to")];
  const bounds: number[] = [];
  for (const [ms, k] of [["param_ri_uf", 1], ["param_ri_ut", 1], ["param_ri_rf", 1000], ["param_ri_rt", 1000]] as const) {
    const v = p.get(ms);
    if (v) bounds.push(Number(v) * k);
  }
  return bounds.length ? [chTs(Math.min(...bounds)), chTs(Math.max(...bounds))] : [null, null];
}
