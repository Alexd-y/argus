"use client";

import Link from "next/link";
import type { ComponentProps } from "react";
import { goToLandingPath } from "@/components/landing/section-scroll";

type SectionLinkProps = Omit<ComponentProps<typeof Link>, "href"> & { href: string };

/** Link to a landing section URL (e.g. /pricing). Scrolls smoothly when already on the landing page. */
export function SectionLink({ href, onClick, ...props }: SectionLinkProps) {
  return (
    <Link
      href={href}
      onClick={(e) => {
        onClick?.(e);
        if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        if (goToLandingPath(href)) e.preventDefault();
      }}
      {...props}
    />
  );
}
