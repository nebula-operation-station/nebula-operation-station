# Nebula look (shared with Nebula Music Studio)

Status: reference for the UI tickets nl01–nl06 (Axel, 1 Dec 2026: "carry the look and feel of the music studio over to NOS").
The music studio's library design that Axel approved on 26 Nov 2026 is `library-2026-11-26.png` in this folder.

## Palette (dark is the default theme)

| Token (studio name) | Dark | Light |
| --- | --- | --- |
| bg | `#070a18` | `#f5f7fb` |
| surface | `#131836` | `#ffffff` |
| surface-2 | `#10153a` | `#eef1fa` |
| border | `#262d5c` | `#d5dbe7` |
| text | `#eceefb` | `#1b2230` |
| muted | `#a6acd0` | `#4f596c` |
| accent | `#8f7dff` | `#2456b8` |
| accent-hover | `#a597ff` | `#1d4a9c` |
| accent-2 (cyan) | `#63d6e8` | `#0f6f83` |
| ok / ok-text | `#1f7f47` / `#5fd38f` | `#1d7a43` |
| warn | `#d9822b` (text on it `#1b1003`) | `#8a5a00` |
| bad / bad-text | `#b83a3a` / `#ff8a8a` | `#b42323` |
| run | `#127487` | `#0e5f6e` |
| on-accent | `#070a18` | `#ffffff` |
| glow / glow-2 | `rgba(143,125,255,.22)` / `rgba(99,214,232,.12)` | `rgba(36,86,184,.14)` / `rgba(15,111,131,.10)` |
| star | `rgba(236,238,251,.7)` | `rgba(27,34,48,.28)` |

Map these onto the existing NOS tokens (`--bg`, `--surface`, `--border`, `--text`, `--text-muted`, `--brand`, `--ok`, `--warn`, …); keep the NOS token names and the theme switch (system/light/dark), make dark the default for new installs.

## Type

- Headings and large numbers: Space Grotesk 500/700 (`--font-display`).
- Body: the system UI stack (unchanged).
- Numbers in tables, IDs, times: JetBrains Mono 400/500 (`--font-numeric`).
- Fonts are self-hosted from `web/static/fonts/` (OFL texts next to them); no external requests (CSP).

## Surfaces

- Background: a faint star field and two soft glows, CSS gradients on `body` only (no image, no script), off with `prefers-contrast: more` and `prefers-reduced-transparency`.
- Cards: radius 14–18 px, 1 px `border`, surface slightly translucent over the background.
- Status as pills with a tone (new/ok/warn/bad/run); buttons in three levels: primary (accent), normal, danger.
- Contrast of every text/background pair ≥ 4.5:1 (body) and ≥ 3:1 (large text, UI parts), checked by a test.
