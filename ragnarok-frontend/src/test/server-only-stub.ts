// Test stub for the `server-only` package.
//
// `server-only` ships a module that throws when imported outside a React Server
// Component build, which is exactly what a vitest node run is. Aliasing the
// import to this empty module (see vitest.config.ts) lets us unit-test the pure,
// side-effect-free exports of server-only modules (e.g. tierToReportTier in
// lib/backend/client.ts) without pulling in the RSC runtime guard.
export {};
