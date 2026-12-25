// The picture that chat programs show for a link, 1200 x 630. demo/tests/page.py takes the photo.
import { esc } from './render.mjs';

export function card({ sha, branch, targets, faults, digest, counts }) {
  const names = ['model-checked', 'fuzzed', 'tested', 'in part', 'not built'];
  const total = counts.reduce((a, b) => a + b, 0);
  return `<!doctype html><meta charset="utf-8"><title>Card</title><style>
* { box-sizing: border-box; margin: 0; }
body { width: 1200px; height: 630px; padding: 64px 72px; background: #111315; color: #e9ebed; font: 28px/1.35 system-ui, sans-serif; display: flex; flex-direction: column; }
h1 { font-size: 68px; font-weight: 650; letter-spacing: -0.02em; line-height: 1.1; }
p { color: #a5adb5; font-size: 32px; margin-top: 12px; }
dl { margin-top: auto; display: grid; grid-template-columns: 230px 1fr; gap: 10px 24px; border-top: 2px solid #32383e; padding-top: 28px; }
dt { color: #a5adb5; } dd, code { font-family: ui-monospace, Menlo, monospace; font-size: 25px; margin: 0; }
</style><h1>coap-verified</h1><p>A CoAP library for Rust, TypeScript and Python, and the evidence for it</p>
<dl><dt>Commit</dt><dd>${sha.slice(0, 7)}${branch ? ` ${esc(branch)}` : ''}</dd>
<dt>RFC clauses</dt><dd>${total}: ${counts.map((n, i) => `${n} ${names[i]}`).join(', ')}</dd>
<dt>Faults</dt><dd>${faults} in the matrix, ${targets} fuzz targets</dd>
<dt>Data</dt><dd>sha256 ${digest}</dd></dl>`;
}
