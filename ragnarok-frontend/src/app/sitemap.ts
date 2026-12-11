import type { MetadataRoute } from "next";
import { SITE_URL } from "@/lib/landing-content";

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    { url: SITE_URL, changeFrequency: "weekly", priority: 1 },
    { url: `${SITE_URL}/start`, changeFrequency: "monthly", priority: 0.8 },
    { url: `${SITE_URL}/sample`, changeFrequency: "monthly", priority: 0.7 },
    { url: `${SITE_URL}/status`, changeFrequency: "daily", priority: 0.3 },
  ];
}
