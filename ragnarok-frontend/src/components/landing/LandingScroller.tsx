"use client";

import { useEffect } from "react";
import { scrollToLandingPath, syncLandingTitle } from "@/components/landing/section-scroll";

/** Scrolls to the section named by the URL on load (e.g. /pricing) and on back/forward. */
export function LandingScroller() {
  useEffect(() => {
    const path = window.location.pathname;
    if (path !== "/") {
      const frame = window.requestAnimationFrame(() => scrollToLandingPath(path));
      return () => window.cancelAnimationFrame(frame);
    }
  }, []);

  useEffect(() => {
    const onPopState = () => {
      scrollToLandingPath(window.location.pathname);
      syncLandingTitle(window.location.pathname);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  return null;
}
