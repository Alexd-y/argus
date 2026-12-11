"use client";

import { useEffect, useRef } from "react";
import GlitchedWriter from "glitched-writer";
import { usePrefersReducedMotion } from "@/components/landing/motion-hooks";

const SCRAMBLE_GLYPHS = "!<>-_\\/[]{}=+*^?#";

function scramble(text: string): string {
  return text.replace(/\S/g, () => SCRAMBLE_GLYPHS[Math.floor(Math.random() * SCRAMBLE_GLYPHS.length)]);
}

/**
 * Renders `text` on the server, then decodes it from scrambled glyphs once on the client.
 * The final text is always the server text, so crawlers and reduced-motion visitors see it as-is.
 */
export function DecodeText({ text, className }: { text: string; className?: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const reducedMotion = usePrefersReducedMotion();

  useEffect(() => {
    const el = ref.current;
    if (!el || reducedMotion) return;
    el.textContent = scramble(text);
    const writer = new GlitchedWriter(el, "neo");
    void writer.write(text);
    return () => {
      writer.pause();
      el.textContent = text;
    };
  }, [text, reducedMotion]);

  return (
    <>
      <span className="sr-only">{text}</span>
      <span ref={ref} aria-hidden className={className}>
        {text}
      </span>
    </>
  );
}
