# DESIGN.md: coap-verified demo

## Overview
Two doors, the same attack on both at the same moment, one with encryption. Mode: **Experience**. The doors are the
picture: a visitor must see who won without reading. Both doors fit on one screen, also on a phone.

## Colors
| role | light | dark | use |
|---|---|---|---|
| bg | `#f2f5f3` | `#101714` | page |
| surface | `#ffffff` | `#19221e` | scene, code |
| text | `#14201b` | `#edf3f0` | body, door frame, normal packets |
| muted | `#4c5b54` | `#a5b4ad` | secondary text |
| line | `#c5cfca` | `#35433c` | borders, wire |
| paint | `#1d5e57` | `#34857b` | doors |
| you | `#ffc53d` | `#ffc53d` | the attacker, and everything the attacker does |
| danger | `#ad2318` | `#ff9185` | the word Open |
| safe | `#1a6a42` | `#6fd6a0` | the word Locked |

`you` is the accent. It never marks normal traffic. The door knob is the one exception.

## Typography
System UI font for text, `ui-monospace` for bytes and packet names. Scale: 13 / 14-15 / 16 / 18-22 / clamp(32, 5vw, 52).

## Layout
Max width 1120px, gutter 20px. Desktop: the two lanes side by side. Phone: one above the other.

## Elevation & Depth
No shadows. The door leaf turns in perspective; nothing else has depth.

## Shapes
Radius 6px for controls and panels, 50% for the attacker, 0 for the doors.

## Components
Pick (button with a second line), lane (phone, wire, door), chip (packet), byte (span), tabs.

## Motion
A packet crosses in 600 ms, linear, transform only. The door swings in 700 ms. With reduced motion, both change at once.

## Known Gaps
No sound. A visitor cannot catch a single packet by hand.

```json design-tokens
{
  "mode": "experience",
  "fonts": ["system-ui", "ui-monospace"],
  "radii": ["0px", "6px", "50%"],
  "allow": { "monospace_ui": true, "uppercase_labels": false, "gradients": false, "shadows": false, "pills": true, "em_dash": false },
  "min_body_px": 13
}
```
