# S8 — Sandbox hardening + detonation observability (notes)

Status: flags in place (`hardening_shirudo_enabled`, `obs_sniffnet_enabled`, default on);
detonation traffic capture implemented + tested (`backend/src/sandbox/detonation_capture.py`).
The runtime-hardening and compose pieces are infra and are documented here as the
remaining, stack-validated steps.

## S8a — shirudo (BSD-2-Clause, eBPF) — optional runtime hardening

`shirudo-dev/shirudo` is an optional observability/hardening layer (signed-BPF +
TPM attestation + OTel telemetry) for the `argus-sandbox` and DETONATION zone.

Correction (re-verified against the live file 2026-11-29): the integration prompt's
claim that `infra/docker-compose.hardened.yml` leaves `worker-cairn` uncovered is
**stale** — the current overlay already routes all four socket-mounting services
(`backend`, `worker-scans`, `worker-general`, **and `worker-cairn`**, lines 136–150)
through the `docker-socket-proxy`, dropping the raw socket bind with `volumes: !override []`.
So the socket-hardening half of S8a is already in place; the `:ro` flag protects the
socket file only — the Docker API behind it stays host-level privilege (see
`docs/security.md`), which is exactly what that proxy overlay mitigates.

The one genuinely remaining S8a item is the shirudo observer itself:

1. ~~Extend `docker-compose.hardened.yml` to include `worker-cairn`~~ — already done
   (verified above); no change needed.
2. Add shirudo as an opt-in sidecar/observer in the DETONATION zone only, gated by
   `settings.hardening_shirudo_enabled`. It must not alter tool execution — verify the
   sandbox tool suite still runs under the loaded BPF layer (acceptance S8). This needs
   the shirudo container image to be built/published first (BSD-2 upstream ships source,
   not an image), so it is deliberately **not** scaffolded as a compose service that
   would reference a non-existent image — that would break `docker compose config`.
   Provision order: build the shirudo image → add it as a separate opt-in overlay
   (`docker-compose.shirudo.yml`) → gate its attach on the runtime flag.

## S8b — detonation traffic capture (implemented)

`backend/src/sandbox/detonation_capture.py` builds a validated argv (list form) for
capturing network evidence during an exploit detonation run:

- Default engine `tcpdump` (ubiquitous on servers) → writes a `.pcap` under `/out`.
- Optional `sniffnet`, run as a **separate process** (never linked).

### License correction

The integration prompt lists `sniffnet` as **GPL-3.0**. The current upstream
(`GyulyVGC/sniffnet`) `Cargo.toml` declares `license = "MIT OR Apache-2.0"` and ships
both `LICENSE-MIT` and `LICENSE-APACHE` — there is **no copyleft obligation**. The
separate-process integration is a design choice, not a license requirement. See
`THIRD_PARTY_LICENSES.md`.

The capture argv is injection-hardened: the interface may not start with `-`, and the
output path is pinned under `/out/*.pcap` with `..` rejected.
