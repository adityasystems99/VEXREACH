"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";

/**
 * Header link for a section. aria-current is "page" when the link is the current page and
 * "true" when the current page is elsewhere in its section (e.g. an assessment under Overview).
 */
export function NavLink({ href, match, children }: { href: string; match: string[]; children: ReactNode }) {
  const pathname = usePathname() ?? "/";
  const inSection = match.some((m) => (m === "/" ? pathname === "/" : pathname === m || pathname.startsWith(`${m}/`)));
  const current = pathname === href ? "page" : inSection ? "true" : undefined;
  return (
    <Link href={href} aria-current={current} className="vx-nav">
      {children}
    </Link>
  );
}
