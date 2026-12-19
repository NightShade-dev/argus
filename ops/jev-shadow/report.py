"""An offline, aggregate-only status page. Never serve individual predictions."""

from datetime import datetime
from html import escape

from provider import MODEL


def stamp(ts):
    return datetime.fromtimestamp(ts).astimezone().strftime('%d.%m %H:%M:%S %Z') if ts else '—'


def count(n):
    return f'{n:,}'.replace(',', '\u202f')


def dollars(nanos):
    return '$' + f'{nanos / 1e9:.6f}'.replace('.', ',')


def render(state):
    c = state['counts']
    groups = state['groups']
    ok = c.get('ok', 0)
    labeled = sum(row['labels'] for row in groups)
    issue = state['problem']
    status = {
        1: 'Нет связи с источником',
        2: 'Проверить ключ, тариф и доступность ZDR',
        3: 'Достигнут лимит расходов',
        4: 'Ответ не подтверждён, повтор отключён',
        5: 'Ошибка чтения или обработки',
        6: 'Нет связи с OpenRouter, запрос не отправлен',
        7: 'В одну секунду больше инцидентов, чем вмещает выборка',
    }.get(issue, f'OpenRouter · HTTP {issue}' if issue else '')
    if not status and state['label_problem']:
        status = 'Нет связи с журналом разметки'
    if not status and not state['last_read']:
        status = 'Ожидание первой выборки'
    warning = bool(status)
    if not status:
        status = 'Обрабатывается очередь' if state['backlog'] else 'Получение данных активно'
    main = []
    for group in groups:
        task = 'ИБ' if group['task'] == 'escalate' else 'DevOps'
        pos = group['positives']
        neg = group['labels'] - pos
        misses = f'{count(group["misses"])} из {count(pos)}' if pos else '—'
        extras = f'{count(group["extras"])} из {count(neg)}' if neg else '—'
        rev = escape(group['model'].removeprefix(MODEL + '-'))
        suggestions = (
            f'{count(group["suggested"])} из {count(group["batch_size"])}'
            if group['batch_size']
            else '—'
        )
        main.append(f"""<tr><th>{task}<small>{rev}</small></th><td data-label="Оценок">{count(group['n'])}</td>
        <td data-label="Средний ответ">{round(group['latency_ms'])} мс</td>
        <td data-label="За вмешательство">{suggestions}</td>
        <td data-label="Меток">{group['labels']}</td>
        <td data-label="Пропусков">{misses}</td><td data-label="Лишних вызовов">{extras}</td></tr>""")
    note = (
        'Оценки сравниваются с независимым решением человека при пороге 0,5.'
        if labeled
        else 'Пока нет независимых решений дежурных. Качество модели ещё нельзя оценить.'
    )
    unknown = c.get('uncertain', 0) + c.get('inflight', 0)
    extra = (
        f' Неподтверждённых запросов — {unknown}. Повторная оплата для них отключена.'
        if unknown
        else ''
    )
    pending = f' Следующая попытка после {stamp(state["retry"])}.' if issue and state['retry'] else ''
    rejected = c.get('rejected', 0)
    if rejected:
        extra += f' Отклонено OpenRouter без оценки — {count(rejected)}.'
    if state.get('truncated'):
        extra += (
            f' Секунда {stamp(state["truncated"])} не поместилась в выборку,'
            ' часть её инцидентов не проверена.'
        )
    return f"""<!doctype html><html lang="ru"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta http-equiv="refresh" content="60"><title>Argus · Теневой режим Jev</title>
<style>
*{{box-sizing:border-box}}body{{margin:0 auto;padding:24px;max-width:980px;background:#f4f7fb;color:#142033;font:16px/1.48 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-variant-numeric:tabular-nums}}
header,footer,.line{{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}}
header,footer,small,.muted{{font-size:.87em;color:#47566d}}header{{padding-bottom:18px;border-bottom:1px solid #cdd8e5}}
header b{{letter-spacing:.18em;color:#142033}}h1{{font-size:clamp(30px,5vw,46px);line-height:1.04;letter-spacing:-.04em;margin:28px 0 14px}}h2{{font-size:1.18em;margin:0}}
p{{margin:9px 0}}.pill{{font-size:.9em;color:#075d49;background:#d7f5eb;border-radius:20px;padding:6px 12px;font-weight:600}}
.warn{{color:#8e3915;background:#fff0d6}}
section,.metric{{background:#fff;border:1px solid #d5dfeb;border-radius:15px;padding:20px}}
.grid{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:18px 0 12px}}
.metric strong{{display:block;font-size:clamp(22px,3vw,34px);letter-spacing:-.03em;color:#1748a2}}
small{{display:block}}table{{width:100%;border-collapse:collapse;font-size:.92em}}.scroll{{overflow-x:auto;margin:10px 0}}
td,th{{text-align:right;padding:10px 6px;border-bottom:1px solid #e1e8f0}}td{{white-space:nowrap}}
td:first-child,th:first-child{{text-align:left}}thead th{{color:#47566d;font-weight:500;font-size:.92em}}
footer{{border-top:1px solid #cdd8e5;margin-top:18px;padding-top:12px}}
@media(max-width:670px){{body{{padding:14px}}section,.metric{{padding:15px}}.grid{{grid-template-columns:repeat(2,minmax(0,1fr))}}.metric:last-child{{grid-column:span 2}}table,tbody,tr,th,td{{display:block}}table{{font-size:.97em}}thead{{display:none}}tr+tr{{margin-top:20px}}th{{display:flex;justify-content:space-between}}td,th{{padding:7px 0}}td[data-label]{{display:flex;align-items:center;justify-content:space-between;gap:6px;white-space:normal}}td[data-label]::before{{content:attr(data-label);font-size:.95em;color:#47566d;text-align:left}}td[colspan]{{white-space:normal}}}}
</style></head>
<body><header><b>ARGUS</b><span>Обновлено {stamp(state['heartbeat'])}</span></header>
<div class="line"><h1>Jev в теневом режиме</h1>
<span id="status" class="pill {'warn' if warning else ''}">{status}</span></div>
<p>Один вопрос на инцидент. Оценка скрыта от дежурного, статус и действия в Argus остаются без изменений.{pending}</p>
<div class="grid">
<div class="metric"><small>Получено оценок</small><strong>{count(ok)}</strong><small>Последняя · {stamp(state['last_decision'])}</small></div>
<div class="metric"><small>Пропущено с ПДн</small><strong>{count(c.get('pii', 0))}</strong><small>Неизвестных правил или форматов · {count(c.get('unknown', 0))}</small></div>
<div class="metric"><small>За последние 30 дней</small><strong>{dollars(state['spend_30d'])}</strong><small>Лимит · &#36;{state['budget_nanos'] // 1_000_000_000} за 30 дней</small></div>
</div>
<section><h2>Сверка с дежурными</h2>
<p>{note} Автоматические закрытия не считаются эталоном.</p>
<div class="scroll"><table><thead><tr><th>Задача</th><th>Оценок</th><th>Средний<br>ответ</th><th>За вмеша­тельство</th><th>Меток</th><th>Пропусков</th><th>Лишних<br>вызовов</th></tr></thead>
<tbody>{''.join(main) or '<tr><td colspan="7">Пока нет оценок</td></tr>'}</tbody></table></div>
<p class="muted">Долю предложений вмешаться показываем группами по 20 оценок. Для проверки точности учитываем только последующие метки дежурного, который не видел ответ модели. Ранее размеченных пропущено — {count(c.get('prior_label', 0))}. Обновление меток · {stamp(state['last_labels'])}.{extra}</p></section>
<p class="muted">Последнее чтение · {stamp(state['last_read'])}. Проверено по {stamp(state['cursor'])}. Срок хранения — {state['retention_days']} дней. При паузе доступны последние 24 часа потока с момента подключения.</p>
<footer><span>{MODEL} · TypeSafe ZDR</span><span>Подключено {stamp(state['since'])}</span></footer>
<script>
const statusNode=document.getElementById('status');
if(Date.now()/1000-{state['heartbeat']}>180){{statusNode.textContent='Данные устарели, проверьте процесс';statusNode.classList.add('warn')}}
</script></body></html>"""
