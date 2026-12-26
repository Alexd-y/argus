import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Scan report | Ragnarøk",
  robots: { index: false, follow: false },
};

export default function ScanLayout({ children }: { children: React.ReactNode }) {
  return children;
}
