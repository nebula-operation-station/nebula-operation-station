# Vendored static assets

Third-party files in this directory are pinned. To update one: download it
from the official upstream release only, verify the bytes, and update this
table in the same commit. Hashes are computed with `sha256sum`; never copy
a hash from a third party.

| File | Upstream | Version | Source URL | SHA-256 |
| --- | --- | --- | --- | --- |
| `htmx.min.js` | [bigskysoftware/htmx](https://github.com/bigskysoftware/htmx) | 4.0.0 | https://github.com/bigskysoftware/htmx/releases/download/v4.0.0/htmx-4.0.0-dist.zip (entry `dist/htmx.min.js`) | `e484d9171a9db30a39c8f16e3d709d4137f3211c659f8e6125816635033d593f` |
| `fonts/space-grotesk-latin-500-normal.woff2` | [Space Grotesk](https://github.com/floriankarsten/space-grotesk) via `@fontsource/space-grotesk@5.3.0` (SIL OFL 1.1, `fonts/OFL-space-grotesk.txt`) | 5.3.0 | https://registry.npmjs.org/@fontsource/space-grotesk/-/space-grotesk-5.3.0.tgz (entry `package/files/space-grotesk-latin-500-normal.woff2`; tarball integrity: see note) | `1b1a8131d9edf975d9decee81e2f2bf504812f7a4f498e5500f28a613e22e64c` |
| `fonts/space-grotesk-latin-700-normal.woff2` | [Space Grotesk](https://github.com/floriankarsten/space-grotesk) via `@fontsource/space-grotesk@5.3.0` (SIL OFL 1.1, `fonts/OFL-space-grotesk.txt`) | 5.3.0 | https://registry.npmjs.org/@fontsource/space-grotesk/-/space-grotesk-5.3.0.tgz (entry `package/files/space-grotesk-latin-700-normal.woff2`; tarball integrity: see note) | `35f8aec56cfd5cbfdb03cc68733a54a0b05bb3617ffcd5fd332badc0b045ca55` |
| `fonts/jetbrains-mono-latin-400-normal.woff2` | [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) via `@fontsource/jetbrains-mono@5.3.0` (SIL OFL 1.1, `fonts/OFL-jetbrains-mono.txt`) | 5.3.0 | https://registry.npmjs.org/@fontsource/jetbrains-mono/-/jetbrains-mono-5.3.0.tgz (entry `package/files/jetbrains-mono-latin-400-normal.woff2`; tarball integrity: see note) | `14425ba9c695763c1547f48a206b7aa60350a33ae23de09f0407877f3fcd89eb` |
| `fonts/jetbrains-mono-latin-500-normal.woff2` | [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) via `@fontsource/jetbrains-mono@5.3.0` (SIL OFL 1.1, `fonts/OFL-jetbrains-mono.txt`) | 5.3.0 | https://registry.npmjs.org/@fontsource/jetbrains-mono/-/jetbrains-mono-5.3.0.tgz (entry `package/files/jetbrains-mono-latin-500-normal.woff2`; tarball integrity: see note) | `cb182feeed4d798ff6961d3c79f7026279448fca0676438aaecb21f3fc39553a` |
| `icons.svg` | [lucide-static](https://npmjs.com/package/lucide-static) | 1.63.0 | https://registry.npmjs.org/lucide-static/-/lucide-static-1.63.0.tgz (tarball sha256 `521f0d535c03b159c6ea9b475920724dee2755005ad7360fd621b9bab7bf211d`; 13 icons assembled into one sprite, see LICENSE-lucide.txt) | `b40dd1c41b9c83543e37b227a6a053a589fce12247cc712bcaccade38a082bf8` |

Fonts (nl01): the four woff2 files and their OFL texts were added by a
maintainer in commit `e359c31b` (Nebula look, `docs/design/nebula-look.md`).
They are the latin subsets of `@fontsource/space-grotesk@5.3.0` and
`@fontsource/jetbrains-mono@5.3.0`, the same files the sister project
Nebula Musik Production vendors (its `web/static/VENDORED.md`, nui01). The
SHA-256 values above are of the committed bytes;
`internal/web/ui/nebula_theme_test.go` checks them against the embedded
files and checks that each font row names its package version and npm
tarball. The fonts are served same-origin from `/static/fonts/`
(`font/woff2`); the OFL texts stay in the repository and are not served.

Provenance status of the fonts (nl01f1, 2026-12-01):

- Checked: the committed SHA-256 of all four files match the hashes NMP
  records for the same files (prefix/suffix as given in the nl01 review:
  space-grotesk 500 `1b1a8131…e64c`, 700 `35f8aec5…ca55`; jetbrains-mono
  400 `14425ba9…89eb`, 500 `cb182fee…553a`).
- **Not yet checked: the npm tarballs themselves.** The agent run of
  nl01f1 had no network access, so the sha512 `dist.integrity` of the two
  tarballs is not recorded here and the extracted files were not compared
  yet. Whoever does the check fills in the two lines below in the same
  commit and removes this item:
  - `@fontsource/space-grotesk@5.3.0` tarball integrity: _to be recorded_
  - `@fontsource/jetbrains-mono@5.3.0` tarball integrity: _to be recorded_

  Procedure (in a new, empty directory):

  ```sh
  npm view @fontsource/space-grotesk@5.3.0 dist.integrity dist.tarball
  npm view @fontsource/jetbrains-mono@5.3.0 dist.integrity dist.tarball
  curl -fsSLO https://registry.npmjs.org/@fontsource/space-grotesk/-/space-grotesk-5.3.0.tgz
  curl -fsSLO https://registry.npmjs.org/@fontsource/jetbrains-mono/-/jetbrains-mono-5.3.0.tgz
  # integrity is "sha512-" + base64 of the raw digest:
  openssl dgst -sha512 -binary space-grotesk-5.3.0.tgz | base64 -w0
  openssl dgst -sha512 -binary jetbrains-mono-5.3.0.tgz | base64 -w0
  tar -xzf space-grotesk-5.3.0.tgz package/files/space-grotesk-latin-500-normal.woff2 package/files/space-grotesk-latin-700-normal.woff2
  tar -xzf jetbrains-mono-5.3.0.tgz package/files/jetbrains-mono-latin-400-normal.woff2 package/files/jetbrains-mono-latin-500-normal.woff2
  sha256sum package/files/*.woff2
  ```

  If an extracted file differs from the committed one, replace the
  committed file with the tarball's and update its SHA-256 in the table.

Cross-check: the same bytes were fetched from
https://unpkg.com/htmx.org@4.0.0/dist/htmx.min.js and are identical
(same SHA-256).
