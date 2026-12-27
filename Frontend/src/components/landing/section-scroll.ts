import { LANDING_TITLE, landingSectionTitle, sectionFromPath } from "@/lib/landing-sections";

const LANDING_MARKER_ID = "what-it-checks";

function scrollBehavior(): ScrollBehavior {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
}

/**
 * Scrolls to a landing section (or the top for "/") when the landing page is mounted.
 * Returns false when the target is not on this page, so the caller can navigate instead.
 */
export function scrollToLandingPath(path: string): boolean {
  if (path === "/") {
    if (!document.getElementById(LANDING_MARKER_ID)) return false;
    window.scrollTo({ top: 0, behavior: scrollBehavior() });
    return true;
  }
  const section = sectionFromPath(path);
  const el = section && document.getElementById(section);
  if (!el) return false;
  el.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
  return true;
}

export function syncLandingTitle(path: string) {
  const section = sectionFromPath(path);
  document.title = section ? landingSectionTitle(section) : LANDING_TITLE;
}

/** Scrolls in place and records the section URL, without a route change. */
export function goToLandingPath(path: string): boolean {
  if (!scrollToLandingPath(path)) return false;
  if (window.location.pathname !== path) window.history.pushState(null, "", path);
  syncLandingTitle(path);
  return true;
}
