import path from "node:path";
import { fileURLToPath } from "node:url";
import type { NextConfig } from "next";

const projectRoot = path.dirname(fileURLToPath(import.meta.url));

const nextConfig: NextConfig = {
  // The ARGUS image runs `next start` against the full node_modules (see Dockerfile):
  // Next's standalone tracing drops transitive runtime deps under pnpm, so we do NOT
  // use output:"standalone".
  turbopack: {
    root: projectRoot,
  },
  outputFileTracingIncludes: {
    "/api/**": ["./src/lib/db/schema.sql"],
  },
};

export default nextConfig;
