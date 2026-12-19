// Предзагрузка ссылок консоли. Все страницы консоли динамические (force-dynamic,
// loading.tsx на (console)): каждая <Link> с автоматической предзагрузкой делает
// запрос RSC к серверу, а router.refresh (автообновление обзора и дашбордов)
// сбрасывает клиентский кэш — и такие ссылки предзагружаются заново. На обзоре
// это давало ~100 запросов в минуту с одной открытой вкладки.
//
// Поэтому <Link> консоли всегда prefetch={false} (Next сам ничего не грузит и
// не повторяет после refresh), а предзагрузку по намерению — наведение, фокус,
// касание — делает router.prefetch один раз на адрес. Когда Next сообщает, что
// данные устарели (onInvalidate, например после router.refresh), адрес просто
// забывается: новая предзагрузка будет только по новому намерению.

type PrefetchFn = (href: string, options?: { onInvalidate?: () => void }) => void;

/** Учёт предзагруженных адресов: intent(href) вызывает prefetch не больше раза до инвалидации. */
export function createIntentPrefetcher(): { intent: (href: string, prefetch: PrefetchFn) => boolean; has: (href: string) => boolean } {
  const done = new Set<string>();
  return {
    intent(href, prefetch) {
      if (done.has(href)) return false;
      done.add(href);
      prefetch(href, { onInvalidate: () => done.delete(href) });
      return true;
    },
    has: (href) => done.has(href),
  };
}

/** Общий на вкладку: десять ссылок на одну карточку — одна предзагрузка. */
export const intentPrefetcher = createIntentPrefetcher();

/** Предзагружать ли по намерению: явный prefetch={false} со страницы — никогда; адрес-объект не поддержан. */
export function wantsIntentPrefetch(explicit: boolean | "auto" | null | undefined, href: unknown): href is string {
  return explicit !== false && typeof href === "string" && href.startsWith("/");
}
