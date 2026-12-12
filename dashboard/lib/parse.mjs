// Funcții pure care extrag starea proiectului din documentele Markdown.
// Sursa de adevăr rămân ROADMAP.md și docs/TESTING.md; dashboard-ul doar le citește.

/** Elimină marcajele Markdown simple dintr-o celulă. */
export function plain(text) {
  return text.replace(/\*\*/g, '').replace(/`/g, '').trim();
}

/** Împarte un rând de tabel Markdown în celule. */
export function cells(row) {
  return row.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => plain(c));
}

/** Rândurile unui tabel care începe după primul rând de antet care conține `headerMatch`. */
export function tableAfter(md, headerMatch) {
  const lines = md.split(/\r?\n/);
  const start = lines.findIndex((l) => l.startsWith('|') && l.includes(headerMatch));
  if (start < 0) return [];
  const rows = [];
  for (let i = start + 2; i < lines.length && lines[i].startsWith('|'); i++) {
    rows.push(cells(lines[i]));
  }
  return rows;
}

/** Clasifică un text de stare în: done | partial | planned. */
export function classify(state) {
  const s = state.toLowerCase();
  if (s.startsWith('parțial') || s.startsWith('partial')) return 'partial';
  if (s.startsWith('gata') || s.startsWith('trec') || s.startsWith('verificat')) return 'done';
  return 'planned';
}

export function parseRoadmap(md) {
  const checklist = [];
  const section = md.split(/\n## /).find((s) => s.startsWith('Etapa 0')) ?? '';
  for (const line of section.split(/\r?\n/)) {
    const m = line.match(/^- \[( |x)\] (.*)$/);
    if (m) checklist.push({ done: m[1] === 'x', text: plain(m[2]) });
  }
  const milestones = tableAfter(md, 'Criteriu de acceptare').map(([id, name, criteria, state = '']) => ({
    id,
    name,
    criteria,
    state,
    status: classify(state),
  }));
  return { checklist, milestones };
}

export function parseTests(md) {
  return tableAfter(md, '| ID |').map(([id, component, test, level, state]) => ({
    id,
    component,
    test,
    level,
    state,
    status: /trec/.test(state) ? 'pass' : 'defined',
  }));
}

/** Elimină secvențele de control ANSI din ieșirea serială. */
export function stripAnsi(text) {
  // eslint-disable-next-line no-control-regex
  return text.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '').replace(/\r/g, '');
}
