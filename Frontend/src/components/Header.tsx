import Link from "next/link";
import { CONTAINER_CLASS } from "@/components/ui/container";
import { ButtonLink } from "@/components/ui/Button";
import { SectionLink } from "@/components/landing/SectionLink";
import { COMPANY_URL, SUPPORT_URL } from "@/lib/landing-content";

const NAV_LINK =
  "items-center cursor-pointer px-3 py-1.5 text-neutral-400 hover:text-[#E3CAFE] hover:bg-[#393A84]/20 rounded-sm";

export function Header() {
  return (
    <header className="sticky top-0 z-50 border-b border-neutral-800 bg-neutral-900">
      <div className={`${CONTAINER_CLASS} flex h-12 items-center justify-between`}>
        <div className="flex items-center gap-2">
          <SectionLink
            href="/"
            className="glitch-text text-white font-semibold tracking-wide cursor-pointer"
            data-text="RAGNARØK"
          >
            RAGNARØK
          </SectionLink>
          <span className="text-neutral-400 text-xs hidden sm:inline">by</span>
          <a
            href={COMPANY_URL}
            className="text-neutral-400 text-xs hover:text-[#E3CAFE] cursor-pointer hidden sm:inline"
          >
            Svalbard Security
          </a>
        </div>
        <nav aria-label="Main" className="flex items-center gap-1 text-xs">
          <SectionLink href="/how-it-works" className={`hidden lg:inline-flex ${NAV_LINK}`}>
            How it works
          </SectionLink>
          <SectionLink href="/pricing" className={`hidden sm:inline-flex ${NAV_LINK}`}>
            Pricing
          </SectionLink>
          <Link href="/sample" className={`inline-flex ${NAV_LINK}`}>
            Sample
          </Link>
          <a href={SUPPORT_URL} className={`hidden sm:inline-flex ${NAV_LINK}`}>
            Support
          </a>
          <ButtonLink href="/start" size="sm" className="ml-1">
            Start scan
          </ButtonLink>
        </nav>
      </div>
    </header>
  );
}
