"use client";

import dynamic from "next/dynamic";
import { useRef } from "react";
import { useInView, usePrefersReducedMotion } from "@/components/landing/motion-hooks";

const Dithering = dynamic(
  () => import("@paper-design/shaders-react").then((mod) => mod.Dithering),
  { ssr: false }
);

/** Full-bleed dithered texture behind the hero. Static when motion is reduced, paused off-screen. */
export function HeroBackdrop() {
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref);
  const reducedMotion = usePrefersReducedMotion();

  return (
    <div
      ref={ref}
      aria-hidden
      className="pointer-events-none absolute inset-y-0 left-1/2 -z-10 w-screen -translate-x-1/2 opacity-30 [mask-image:radial-gradient(ellipse_at_center,black_20%,transparent_75%)]"
    >
      <Dithering
        className="h-full w-full"
        colorBack="#0a0a0a"
        colorFront="#A655F7"
        shape="warp"
        type="4x4"
        size={2}
        speed={reducedMotion || !inView ? 0 : 0.35}
      />
    </div>
  );
}
