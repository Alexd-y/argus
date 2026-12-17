# Bundled fonts — `backend/templates/reports/_fonts/`

PDF report templates (Midgard / Asgard / Valhalla) reference these
WOFF2 font files via `@font-face` declarations in their respective
`pdf_styles.css`. WeasyPrint resolves the URLs relative to the HTML's
`base_url`, which `pdf_backend.WeasyPrintBackend.render` sets to the
template directory.

## Inventory

| File | Family | Weight | Style | License | Source |
|------|--------|--------|-------|---------|--------|
| `Inter-Light.woff2`    | Inter      | 300 | normal | SIL OFL 1.1 | rsms/inter v4.1 `web/` |
| `Inter-Regular.woff2`  | Inter      | 400 | normal | SIL OFL 1.1 | <https://rsms.me/inter/> |
| `Inter-Medium.woff2`   | Inter      | 500 | normal | SIL OFL 1.1 | rsms/inter v4.1 `web/` |
| `Inter-SemiBold.woff2` | Inter      | 600 | normal | SIL OFL 1.1 | rsms/inter v4.1 `web/` |
| `Inter-Bold.woff2`     | Inter      | 700 | normal | SIL OFL 1.1 | <https://rsms.me/inter/> |
| `Inter-ExtraBold.woff2`| Inter      | 800 | normal | SIL OFL 1.1 | rsms/inter v4.1 `web/` |
| `Inter-Italic.woff2`   | Inter      | 400 | italic | SIL OFL 1.1 | <https://rsms.me/inter/> |
| `JetBrainsMono-Regular.woff2` | JetBrains Mono | 400 | normal | SIL OFL 1.1 | JetBrains/JetBrainsMono v2.304 `fonts/webfonts/` |
| `JetBrainsMono-Bold.woff2`    | JetBrains Mono | 700 | normal | SIL OFL 1.1 | JetBrains/JetBrainsMono v2.304 `fonts/webfonts/` |
| `DejaVuSans.woff2`     | DejaVu Sans | 400 | normal | Bitstream Vera + DejaVu changes (public-domain-ish, see <https://dejavu-fonts.github.io/License.html>) | jsDelivr `dejavu-fonts-ttf@2.37.3`, converted to WOFF2 with `fontTools` |

The Ragnarøk report suite (`src/reports/renderers/ragnarok_css.py`) base64-embeds the
nine Inter + JetBrains Mono faces above into its single inlined stylesheet, so a report
never falls back to a system serif for a weight it uses. Every Inter / JetBrains Mono
file is a full-Unicode static woff2 (Latin + Latin-Ext + Cyrillic in one file), which is
why there are nine `@font-face` rules rather than per-subset splits. DejaVu Sans remains
the WeasyPrint system fall-back for glyphs outside those families (Greek, maths, emoji).

### SHA-256 of the fonts added for F4.1

```
Inter-Light.woff2            e111a1e2ad914ccda9179b95e83fb10234dd52a1932e0b93c480476227983fd9
Inter-Medium.woff2           0ff3e94614e1493eb556314fd247ae6c4a85a7783b4cc86be539940cf83f2a48
Inter-SemiBold.woff2         5cb7103e4e605989afebc03d989c79201e54b21b5183db33981f70db9178a301
Inter-ExtraBold.woff2        6f75025856f8db1b2186e9cb89be9de9894932c8b7b20f4df5e65916ff714e34
JetBrainsMono-Regular.woff2  a9cb1cd82332b23a47e3a1239d25d13c86d16c4220695e34b243effa999f45f2
JetBrainsMono-Bold.woff2     c503cc5ec5f8b2c7666b7ecda1adf44bd45f2e6579b2eba0fc292150416588a2
```

## Replacing the bundled set

If you need to ship a customer-facing brand variant:

1. Drop the new WOFF2 files into this directory (preserving the file
   names above so the CSS does not need patching), **or**
2. Edit the `@font-face` declarations in
   `backend/templates/reports/{midgard,asgard,valhalla}/pdf_styles.css`
   to point at the new file names — keep the relative path
   `../_fonts/<file>` so PDF rendering stays portable.

After swapping fonts re-run `pytest backend/tests/integration/reports/test_pdf_branded.py`
to refresh snapshot baselines.

## Licensing notes

* **Inter** is Copyright © 2016–present The Inter Project Authors,
  released under the SIL Open Font License v1.1. The full licence text
  ships with every Inter release at
  <https://github.com/rsms/inter/blob/master/LICENSE.txt>.
* **JetBrains Mono** is Copyright © 2020 The JetBrains Mono Project
  Authors, released under the SIL Open Font License v1.1. See
  <https://github.com/JetBrains/JetBrainsMono/blob/master/OFL.txt>.
* **DejaVu Sans** is derived from Bitstream Vera Fonts and released
  under the same permissive licence. See
  <https://dejavu-fonts.github.io/License.html>.

ARGUS does not modify the upstream font binaries. If you require an
audit trail for compliance (e.g. enterprise legal review), recompute
the SHA-256 of the bundled files with:

```powershell
Get-ChildItem backend\templates\reports\_fonts -Filter *.woff2 |
  ForEach-Object { Get-FileHash $_.FullName -Algorithm SHA256 }
```
