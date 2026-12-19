"use client";

import NextLink from "next/link";
import { useRouter } from "next/navigation";
import type { ComponentProps } from "react";
import { intentPrefetcher, wantsIntentPrefetch } from "@/lib/shared/link-prefetch";

/**
 * Ссылка консоли: next/link без автоматической предзагрузки (prefetch={false}
 * всегда — ни по зоне видимости, ни повторно после router.refresh); по намерению
 * (наведение, фокус, касание) адрес предзагружается один раз через router.prefetch.
 * Почему — lib/shared/link-prefetch. Подключается вместо next/link:
 * `import Link from "@/components/console/link"`.
 */
export default function Link({ prefetch, onMouseEnter, onTouchStart, onFocus, ...props }: ComponentProps<typeof NextLink>) {
  const router = useRouter();
  const intent = () => {
    // kind не передаём: router.prefetch по умолчанию берёт AUTO (как <Link> с
    // prefetch по умолчанию — до границы loading), а тип Next требует поле зря.
    if (wantsIntentPrefetch(prefetch, props.href)) {
      intentPrefetcher.intent(props.href, (href, options) => router.prefetch(href, options as Parameters<typeof router.prefetch>[1]));
    }
  };
  return (
    <NextLink
      {...props}
      prefetch={false}
      onMouseEnter={(e) => {
        intent();
        onMouseEnter?.(e);
      }}
      onTouchStart={(e) => {
        intent();
        onTouchStart?.(e);
      }}
      onFocus={(e) => {
        intent();
        onFocus?.(e);
      }}
    />
  );
}
