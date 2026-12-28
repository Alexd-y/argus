"use client";

import { AnimatedSpan, Terminal, TypingAnimation } from "@/components/ui/Terminal";
import { usePrefersReducedMotion } from "@/components/landing/motion-hooks";
import { SCAN_STAGES } from "@/lib/scan-tiers";

const COMMAND = "$ ragnarok scan example.com --level full-surface";

/** A scripted scan run in a terminal: what the product does, in about five seconds. */
export function ScanReplay({ summary }: { summary: string }) {
  const reducedMotion = usePrefersReducedMotion();

  const lines = [
    { text: "✓ Ownership verified (DNS TXT)", className: "text-emerald-400" },
    ...SCAN_STAGES.map((stage) => ({ text: `✓ ${stage}`, className: "text-neutral-400" })),
    { text: summary, className: "text-[#E3CAFE]" },
    { text: "Report ready → /scan/7f3a…", className: "text-neutral-400" },
  ];

  const terminal = reducedMotion ? (
    <Terminal title="ragnarok" sequence={false}>
      <span className="text-xs text-white">{COMMAND}</span>
      {lines.map((line) => (
        <span key={line.text} className={`text-xs ${line.className}`}>
          {line.text}
        </span>
      ))}
    </Terminal>
  ) : (
    <Terminal title="ragnarok">
      <TypingAnimation duration={35} className="text-white">
        {COMMAND}
      </TypingAnimation>
      {lines.map((line) => (
        <AnimatedSpan key={line.text} className={line.className}>
          {line.text}
        </AnimatedSpan>
      ))}
    </Terminal>
  );

  return (
    <figure>
      <figcaption className="sr-only">Example scan output</figcaption>
      <ol className="sr-only">
        {lines.map((line) => (
          <li key={line.text}>{line.text}</li>
        ))}
      </ol>
      <div aria-hidden>{terminal}</div>
    </figure>
  );
}
