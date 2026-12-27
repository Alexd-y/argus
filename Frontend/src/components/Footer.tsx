import Link from "next/link";
import { CONTAINER_CLASS } from "@/components/ui/container";
import { COMPANY_URL, PENTEST_CONTACT_URL, SUPPORT_EMAIL, SUPPORT_URL } from "@/lib/landing-content";

export function Footer() {
  return (
    <footer className="border-t border-neutral-800 bg-neutral-900">
      <div className={`${CONTAINER_CLASS} py-4`}>
        <div className="flex flex-col sm:flex-row sm:flex-wrap items-center justify-between gap-2 sm:gap-4 text-xs">
          <div className="flex items-center gap-2 sm:gap-4">
            <span className="text-neutral-400">Svalbard Security Inc.</span>
            <span aria-hidden className="text-neutral-700 hidden sm:inline">|</span>
            <a href={`mailto:${SUPPORT_EMAIL}`} className="cursor-pointer text-neutral-500 hover:text-[#E3CAFE]">
              {SUPPORT_EMAIL}
            </a>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-3 sm:gap-4 text-neutral-500">
            <a href={SUPPORT_URL} className="cursor-pointer hover:text-[#E3CAFE]">
              Support
            </a>
            <a href={PENTEST_CONTACT_URL} className="cursor-pointer hover:text-[#E3CAFE]">
              Manual pentest
            </a>
            <a href={`${COMPANY_URL}/products/heimdall`} target="_blank" rel="noopener noreferrer" className="cursor-pointer hover:text-[#E3CAFE]">
              24/7 monitoring
            </a>
            <Link href="/status" className="cursor-pointer hover:text-[#E3CAFE]">
              Status
            </Link>
            <a href={`${COMPANY_URL}/terms`} target="_blank" rel="noopener noreferrer" className="cursor-pointer hover:text-[#E3CAFE]">
              Terms
            </a>
            <a href={`${COMPANY_URL}/privacy`} target="_blank" rel="noopener noreferrer" className="cursor-pointer hover:text-[#E3CAFE]">
              Privacy
            </a>
            <span suppressHydrationWarning>© {new Date().getFullYear()}</span>
          </div>
        </div>
        <p className="mt-3 text-xs text-neutral-600 leading-relaxed text-center sm:text-left">
          Authorized testing only. Unauthorized access to computer systems is illegal.
        </p>
      </div>
    </footer>
  );
}
