import path from "node:path";
import { fileURLToPath } from "node:url";
import type { NextConfig } from "next";

const projectRoot = path.dirname(fileURLToPath(import.meta.url));

const nextConfig: NextConfig = {
  // Self-contained server bundle for the ARGUS docker image (see Dockerfile).
  output: "standalone",
  turbopack: {
    root: projectRoot,
  },
  outputFileTracingIncludes: {
    "/api/**": ["./src/lib/db/schema.sql"],
  },
};

export default nextConfig;
