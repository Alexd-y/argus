# BugHunter playbooks — attribution (CC BY 4.0)

Vendored vulnerability-class hunting playbooks from
**[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)** by
**Sachin Sharma**.

- **Content** (these `*.md` playbooks — methodology, payloads, chain templates):
  Creative Commons Attribution 4.0 International (CC BY 4.0).
- Integrity-protected by `MANIFEST.sha256` (changing a file without regenerating
  the manifest fails `bughunter_playbooks.verify_manifest()` / `load_playbook(verify=True)`).

Scope honored: internal-AD / C2 / post-exploitation / evasion playbooks are **not**
imported. Only the authorized-target web/app vulnerability classes are vendored.
This is a representative core set (10 classes); the full `hunt-*` set can be
imported with the same machinery. See `THIRD_PARTY_LICENSES.md` and
`third_party/Claude-BugHunter/ATTRIBUTION.md`.
