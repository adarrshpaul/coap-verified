// The small part of Markdown that our own documents use. The website shows them, so that a fact has one place.
import { esc, name } from './render.mjs';

/** The text below a heading, up to the next heading of the same or a higher level. */
export function section(text, title) {
  const lines = text.split('\n');
  const start = lines.findIndex((l) => /^#+ /.test(l) && l.replace(/^#+ /, '') === title);
  if (start < 0) throw new Error(`no heading "${title}"`);
  const level = lines[start].match(/^#+/)[0].length;
  const length = lines.slice(start + 1).findIndex((l) => new RegExp(`^#{1,${level}} `).test(l));
  return lines.slice(start + 1, length < 0 ? undefined : start + 1 + length).join('\n');
}

export const slug = (s) => s.toLowerCase().replace(/[^\w ]/g, '').trim().replace(/ +/g, '-');

export function html(text, link, level = 0) {
  const inline = (s) => {
    const code = [];
    return esc(s.replace(/`([^`]+)`/g, (_, c) => `\u0001${code.push(c) - 1}\u0001`))
      .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, t, to) => `<a href="${link(to)}">${t}</a>`)
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/\u0001(\d+)\u0001/g, (_, i) => `<code>${name(code[i])}</code>`);
  };
  const cells = (l) => l.replace(/^\||\|$/g, '').split('|').map((c) => inline(c.trim()));
  const out = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const l = lines[i];
    const take = (test) => { const all = [lines[i]]; while (i + 1 < lines.length && test(lines[i + 1])) all.push(lines[(i += 1)]); return all; };
    if (!l.trim()) continue;
    if (l.startsWith('```')) {
      const body = take((n) => !n.startsWith('```')).slice(1); i += 1;
      out.push(`<pre tabindex="0"><code>${esc(body.join('\n'))}</code></pre>`);
    } else if (/^#+ /.test(l)) {
      const n = Math.min(l.match(/^#+/)[0].length + level, 6), t = l.replace(/^#+ /, '');
      out.push(`<h${n} id="${slug(t)}">${inline(t)}</h${n}>`);
    } else if (l.startsWith('|')) {
      const [head, , ...rows] = take((n) => n.startsWith('|'));
      const titles = cells(head);
      const th = titles.some(Boolean) ? `<thead><tr>${titles.map((c) => `<th scope="col">${c}</th>`).join('')}</tr></thead>` : '';
      out.push(`<div class="scroll" tabindex="0" role="group" aria-label="Table"><table class="doc">${th}<tbody>${rows.map((r) => `<tr>${cells(r).map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
    } else if (l.startsWith('- ')) {
      const items = [];
      for (const n of take((n) => n.startsWith('- ') || /^ {2,}\S/.test(n))) n.startsWith('- ') ? items.push(n.slice(2)) : (items[items.length - 1] += ` ${n.trim()}`);
      out.push(`<ul>${items.map((t) => `<li>${inline(t)}</li>`).join('')}</ul>`);
    } else {
      out.push(`<p>${inline(take((n) => n.trim() && !/^(#|\||- |```)/.test(n)).join(' '))}</p>`);
    }
  }
  return out.join('\n');
}
