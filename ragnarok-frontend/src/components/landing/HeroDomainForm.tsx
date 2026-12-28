import { buttonClass } from "@/components/ui/Button";

/** Plain GET form so it works before hydration; /start reads `target` and pre-fills the scan form. */
export function HeroDomainForm() {
  return (
    <form action="/start" method="get" className="mx-auto flex w-full max-w-xl flex-col gap-3 sm:flex-row">
      <label htmlFor="hero-target" className="sr-only">
        Domain to scan
      </label>
      <input
        id="hero-target"
        name="target"
        type="text"
        inputMode="url"
        autoComplete="url"
        spellCheck={false}
        required
        maxLength={300}
        placeholder="Enter your domain, e.g. example.com"
        className="min-w-0 flex-1 rounded-sm border border-neutral-700 bg-neutral-950/80 px-4 py-3 text-sm text-white placeholder:text-neutral-500 backdrop-blur-sm transition-colors hover:border-neutral-600 focus:border-brand-text focus:outline-none"
      />
      <button type="submit" className={buttonClass("primary", "lg")}>
        Start a free scan
      </button>
    </form>
  );
}
