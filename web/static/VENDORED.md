# Vendored static assets

Third-party files in this directory are pinned. To update one: download it
from the official upstream release only, verify the bytes, and update this
table in the same commit. Hashes are computed with `sha256sum`; never copy
a hash from a third party.

| File | Upstream | Version | Source URL | SHA-256 |
| --- | --- | --- | --- | --- |
| `htmx.min.js` | [bigskysoftware/htmx](https://github.com/bigskysoftware/htmx) | 4.0.0 | https://github.com/bigskysoftware/htmx/releases/download/v4.0.0/htmx-4.0.0-dist.zip (entry `dist/htmx.min.js`) | `e484d9171a9db30a39c8f16e3d709d4137f3211c659f8e6125816635033d593f` |
| `fonts/space-grotesk-latin-500-normal.woff2` | [Space Grotesk](https://github.com/floriankarsten/space-grotesk) (SIL OFL 1.1, `fonts/OFL-space-grotesk.txt`) | see note | see note | `1b1a8131d9edf975d9decee81e2f2bf504812f7a4f498e5500f28a613e22e64c` |
| `fonts/space-grotesk-latin-700-normal.woff2` | [Space Grotesk](https://github.com/floriankarsten/space-grotesk) (SIL OFL 1.1, `fonts/OFL-space-grotesk.txt`) | see note | see note | `35f8aec56cfd5cbfdb03cc68733a54a0b05bb3617ffcd5fd332badc0b045ca55` |
| `fonts/jetbrains-mono-latin-400-normal.woff2` | [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) (SIL OFL 1.1, `fonts/OFL-jetbrains-mono.txt`) | see note | see note | `14425ba9c695763c1547f48a206b7aa60350a33ae23de09f0407877f3fcd89eb` |
| `fonts/jetbrains-mono-latin-500-normal.woff2` | [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) (SIL OFL 1.1, `fonts/OFL-jetbrains-mono.txt`) | see note | see note | `cb182feeed4d798ff6961d3c79f7026279448fca0676438aaecb21f3fc39553a` |
| `icons.svg` | [lucide-static](https://npmjs.com/package/lucide-static) | 1.63.0 | https://registry.npmjs.org/lucide-static/-/lucide-static-1.63.0.tgz (tarball sha256 `521f0d535c03b159c6ea9b475920724dee2755005ad7360fd621b9bab7bf211d`; 13 icons assembled into one sprite, see LICENSE-lucide.txt) | `b40dd1c41b9c83543e37b227a6a053a589fce12247cc712bcaccade38a082bf8` |

Fonts (nl01): the four woff2 files and their OFL texts were added by a
maintainer in commit `e359c31b` (Nebula look, `docs/design/nebula-look.md`).
The file names follow the Fontsource latin subsets (`@fontsource/space-grotesk`,
`@fontsource/jetbrains-mono`); the exact package version and download URL
are not recorded in that commit and must be filled in by whoever verifies
the bytes against upstream. The SHA-256 values above are of the committed
bytes; `internal/web/ui/nebula_theme_test.go` checks them against the
embedded files. The fonts are served same-origin from `/static/fonts/`
(`font/woff2`); the OFL texts stay in the repository and are not served.

Cross-check: the same bytes were fetched from
https://unpkg.com/htmx.org@4.0.0/dist/htmx.min.js and are identical
(same SHA-256).
