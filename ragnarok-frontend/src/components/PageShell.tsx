import type { ReactNode } from "react";
import { Header } from "@/components/Header";
import { Footer } from "@/components/Footer";
import { CONTAINER_CLASS } from "@/components/ui/container";

export function PageShell({
  children,
  mainClassName = "py-6 sm:py-10",
}: {
  children: ReactNode;
  mainClassName?: string;
}) {
  return (
    <div className="flex min-h-screen flex-col overflow-x-clip bg-neutral-950 font-mono text-sm">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-2 focus:z-[60] focus:rounded-sm focus:bg-white focus:px-3 focus:py-2 focus:text-xs focus:text-neutral-950"
      >
        Skip to content
      </a>
      <Header />
      <main id="main" tabIndex={-1} className={`flex flex-1 outline-none ${mainClassName}`}>
        <div className={CONTAINER_CLASS}>{children}</div>
      </main>
      <Footer />
    </div>
  );
}
