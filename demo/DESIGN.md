# DESIGN.md: coap-verified website

## Overview
A reference work for engineers who doubt us. Each page opens with evidence: bytes, a checker result, a table with links to
tests. No slogans, no pictures that show nothing. Mode: **Read**. The page is complete without JavaScript, and scripts only
add the replay controls and the byte inspector.

## Colors
| role | light | dark | use |
|---|---|---|---|
| bg | `#ffffff` | `#111315` | page |
| surface | `#f4f6f7` | `#1a1d20` | bytes, checker output, code |
| text | `#16191d` | `#e9ebed` | body |
| muted | `#545c65` | `#a5adb5` | secondary text, "none found", "out of scope" |
| line | `#d5dadf` | `#32383e` | table rules, borders |
| accent | `#0b57b0` | `#8dbcf7` | links, the selected byte or step |
| pass | `#14663b` | `#74d29f` | a check that holds |
| fail | `#b3261e` | `#ff9b90` | a broken property, an invalid packet |
| warn | `#7a5200` | `#e8bd62` | an option that a receiver must refuse |

Color never carries a meaning alone: the word is always there.

## Typography
System UI font for text. `ui-monospace` for bytes, names of tests, commands and numbers from a run. Scale: 14 / 16 / 20 / 26 /
clamp(28, 4vw, 40). Numbers in tables use `tabular-nums`. Running text is at most 72 characters wide.

## Layout
Max width 1200px, gutter 24px (16px on a phone). Space between sections 72px. The hero has two panes of equal width: the wire on
the left, the result on the right. Below 860px they are one above the other. Wide tables scroll inside their own box, with
a fixed first column.

## Elevation & Depth
None. A pane is a surface color with a 1px line.

## Shapes
Radius 4px for panes, inputs and buttons, 0 for everything else.

## Components
Nav (five links, nothing else), byte (button, 2 digits), field list, checker output, stepper, evidence mark (sign and word),
table, copy button. The footer is one line.

## Do's and Don'ts
- A number stands next to its date, machine and commit.
- A row with "none found" is about our search, not about the quality of a project.
- No badge walls, no testimonials, no footer columns, no ranking of other projects.

## Responsive Behavior
Works from 360px. Touch targets are 44px high for controls. Bytes and links in tables may be smaller.

## Motion
None, except the change of colors on hover (100 ms).

## Known Gaps
The replay has one script. A visitor can change the network, not the order of the commands.

```json design-tokens
{
  "mode": "read",
  "fonts": ["system-ui", "ui-monospace"],
  "radii": ["0px", "4px"],
  "allow": { "monospace_ui": true, "uppercase_labels": false, "gradients": false, "shadows": false, "pills": false, "em_dash": false },
  "min_body_px": 14
}
```
