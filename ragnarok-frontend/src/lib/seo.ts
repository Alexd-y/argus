import type { Metadata } from "next";

export const SITE_NAME = "Ragnarøk by Svalbard Security";

export const SITE_DESCRIPTION =
  "Run an online penetration test of your website. Ragnarøk scans a domain you own from the outside — open services, vulnerabilities, TLS and headers, subdomains and leaked credentials. Free overview in minutes; pay only to unlock the full report.";

/** Served by `src/app/opengraph-image.tsx`. A page's own `openGraph` replaces the root one, image included. */
const OG_IMAGE = {
  url: "/opengraph-image",
  width: 1200,
  height: 630,
  alt: "Ragnarøk — online website pentest by Svalbard Security",
};

/** Title, description, canonical and matching Open Graph / Twitter fields for a public page. */
export function pageMetadata({
  title,
  description,
  path,
}: {
  title: string;
  description: string;
  path: string;
}): Metadata {
  return {
    title,
    description,
    alternates: { canonical: path },
    openGraph: {
      type: "website",
      siteName: SITE_NAME,
      locale: "en_CA",
      title,
      description,
      url: path,
      images: [OG_IMAGE],
    },
    twitter: { card: "summary_large_image", title, description, images: [OG_IMAGE] },
  };
}
