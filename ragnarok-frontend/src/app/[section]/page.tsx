import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { LandingPage } from "@/components/landing/LandingPage";
import {
  LANDING_SECTIONS,
  LANDING_SECTION_DESCRIPTIONS,
  isLandingSection,
  landingSectionTitle,
} from "@/lib/landing-sections";
import { pageMetadata } from "@/lib/seo";

export const dynamicParams = false;

export function generateStaticParams() {
  return Object.keys(LANDING_SECTIONS).map((section) => ({ section }));
}

export async function generateMetadata({ params }: { params: Promise<{ section: string }> }): Promise<Metadata> {
  const { section } = await params;
  if (!isLandingSection(section)) return {};
  return pageMetadata({
    title: landingSectionTitle(section),
    description: LANDING_SECTION_DESCRIPTIONS[section],
    path: "/",
  });
}

/** Same page as "/", scrolled to the section in the URL. Canonical stays "/". */
export default async function LandingSectionPage({ params }: { params: Promise<{ section: string }> }) {
  const { section } = await params;
  if (!isLandingSection(section)) notFound();
  return <LandingPage />;
}
