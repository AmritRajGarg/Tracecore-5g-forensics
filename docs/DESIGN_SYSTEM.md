# TraceCore 5G — Design System Documentation

## Design Language: Spatial Brutalist Signal Intelligence

TraceCore 5G blends three architectural principles into a single coherent visual identity:

1. **Spatial Interface & Glassmorphism**
   - Frosted-glass panels (`rgba(15, 20, 32, 0.66)`, `backdrop-filter: blur(20px) saturate(155%)`) over an obsidian (`#07090F`) technical coordinate-grid canvas with subtle spectral radial washes.
   - Specular `1px` top-edge highlights and smooth `260ms cubic-bezier(0.22, 1, 0.36, 1)` drawer transitions.
2. **Neo-Brutalism**
   - Bold `Space Grotesk` display headings, `1.5px` structural borders, offset hard-shadow accents (`--lime: #C8FF32`, `--cyan: #22D3EE`), numeric workspace kickers (`01 //` – `06 //`), and asymmetric multi-column grid compositions.
3. **Futuristic Signal Intelligence Laboratory**
   - Interactive 5G RAN/Core/DFIR topology SVG with animated signal conduits (`N2 · SCTP/38412`, `N3 · GTP-U/2152`) and clickable node drill-downs.
   - Real-data packet-timing & byte-length spectrum strip (explicitly labelled as packet metadata, never fabricated RF spectrum).
   - Interactive ECharts force-directed Evidence Relationship Graph, Sankey endpoint flows, Protocol × Source heatmaps, and UTC chronological swimlanes.

## Color & Typography Tokens

| Token | Value | Role |
|---|---|---|
| `--bg-obsidian` | `#07090F` | Deep laboratory grid canvas |
| `--glass-surface` | `rgba(15, 20, 32, 0.66)` | Primary frosted spatial panel |
| `--cyan` | `#22D3EE` | Signal Cyan — primary protocol telemetry & active states |
| `--lavender` | `#B794F4` | Electric Lavender — 5G control-plane & tunnel indicators |
| `--lime` | `#C8FF32` | Acid Lime — neo-brutalist action CTAs, index tags, active markers |
| `--amber` | `#F59E0B` | Controlled Amber — high-severity warnings & N2 alerts |
| `--crimson` | `#F43F5E` | Threat Crimson — critical indicators & zero-TEID anomalies |
| `--emerald` | `#10B981` | Verified Emerald — SHA-256 verified integrity & healthy links |

- **Display:** `Space Grotesk`
- **UI Body:** `Inter`
- **Identifiers / Metrics:** `JetBrains Mono` (`tabular-nums`)

## Persistent Shell & Navigation Architecture

- **Permanent Top Header (`64px` fixed):** Custom geometric TraceCore 5G SVG emblem (orbital wave + hex-aperture + 3-node trace path), `TRACECORE 5G` lockup, `5G Signal Intelligence & Digital Forensics` descriptor, provenance pill, TShark status, Global Search (`/`), and quick actions. Remains visible regardless of drawer state.
- **Permanent Left Navigation Rail (`48px` fixed):** Anchored on the extreme left with a prominent **three-dot menu trigger** (`•••`) at top and crisp SVG icons + live alert/vault badges for all 6 modules. Never draggable or hidden when collapsed.
- **Expandable Spatial Drawer (`278px`):** Slides open smoothly from the 48px rail to expose full module categories, active dataset switcher, case metadata editor, and analytical scope boundary notice.
