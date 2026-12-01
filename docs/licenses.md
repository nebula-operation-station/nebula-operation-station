# Third-party licences

Nebula Operation Station is licensed under AGPL-3.0-or-later (`LICENSE`).
This list covers third-party files shipped inside the binary as web
assets. Go module dependencies carry their own licences in the module
cache and are recorded in `go.mod`/`go.sum`; the pinned web assets and
their SHA-256 values are in `web/static/VENDORED.md`.

| Component | Files | Licence | Licence text |
| --- | --- | --- | --- |
| htmx 4.0.0 | `web/static/htmx.min.js` | see upstream (the minified file carries no header) | https://github.com/bigskysoftware/htmx (`LICENSE`) |
| Lucide icons (lucide-static 1.63.0) | `web/static/icons.svg` | ISC | `web/static/LICENSE-lucide.txt` |
| Space Grotesk (500, 700; latin) | `web/static/fonts/space-grotesk-latin-*-normal.woff2` | SIL Open Font License 1.1 | `web/static/fonts/OFL-space-grotesk.txt` |
| JetBrains Mono (400, 500; latin) | `web/static/fonts/jetbrains-mono-latin-*-normal.woff2` | SIL Open Font License 1.1 | `web/static/fonts/OFL-jetbrains-mono.txt` |

The fonts are used unmodified and only embedded in the web UI (the OFL
allows bundling with software of any licence; the font files themselves
stay under the OFL and must not be sold on their own). They are served
same-origin from `/static/fonts/` with `font/woff2`, so the UI makes no
external font request (CSP `default-src 'self'`).
