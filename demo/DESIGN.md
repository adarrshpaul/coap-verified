# DESIGN.md: coap-verified demo

## Overview
One page where the visitor is the network between a phone and a door lock. Mode: **Experience**. The packet
log is the picture; everything else stays quiet.

## Colors
| role | light | dark | use |
|---|---|---|---|
| bg | `#f4f6f8` | `#101316` | page |
| surface | `#ffffff` | `#191d21` | log, inspector |
| text | `#14181c` | `#eef1f4` | body |
| muted | `#525b65` | `#a2acb7` | secondary text |
| line | `#cfd5db` | `#333a42` | borders, lanes |
| wire | `#1f5fae` | `#7db4f5` | packets between phone and lock |
| you | `#a33104` | `#ff8a5c` | everything the visitor does to the network |
| safe | `#0c6332` | `#4ade80` | locked, refused |

`you` is the accent. It never marks normal traffic.

## Typography
System UI font for text, `ui-monospace` for bytes and packet names. Scale: 13 / 15 / 18 / 24 / clamp(32, 5vw, 56).

## Layout
Max width 1160px, gutter 20px. Desktop: log 3fr, inspector 2fr. Phone: one column.

## Elevation & Depth
No shadows. Borders separate surfaces.

## Shapes
Radius 6px for controls and panels, 0 for lanes, 50% for the switch knob.

## Components
Button (border; primary is filled with `text`), switch, range, packet row (a button), byte (a span).

## Motion
A packet crosses in 700 ms, linear, transform only: that is its real delay in the simulated network. With reduced motion,
the row shows the end state at once.

## Known Gaps
No sound, no touch gesture to catch a packet in flight.

```json design-tokens
{
  "mode": "experience",
  "fonts": ["system-ui", "ui-monospace"],
  "radii": ["0px", "6px", "50%", "12px"],
  "allow": { "monospace_ui": true, "uppercase_labels": false, "gradients": false, "shadows": false, "pills": true, "em_dash": false },
  "min_body_px": 13
}
```
