import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// Unit-test harness for the Ragnarøk client frontend.
//
// Scope is the server-only / pure domain logic under src/lib — tier access,
// the dark-web paywall projection, canonical-payload guards and tier mapping.
// These paths gate what a customer is allowed to see, so they are the pieces
// that must never regress silently. React component rendering is out of scope
// here (node environment, no jsdom); add a separate jsdom project if/when the
// UI components need their own suite.
export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
    globals: false,
  },
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
      // The `server-only` guard throws outside an RSC build; stub it so the pure
      // exports of server-only modules can be unit-tested in the node env.
      "server-only": fileURLToPath(new URL("./src/test/server-only-stub.ts", import.meta.url)),
    },
  },
});
