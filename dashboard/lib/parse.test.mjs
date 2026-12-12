import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parseRoadmap, parseTests, stripAnsi, classify, cells } from './parse.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

test('celulele de tabel sunt curățate de Markdown', () => {
  assert.deepEqual(cells('| M1 | `djenner-boot` | **parțial** |'), ['M1', 'djenner-boot', 'parțial']);
});

test('clasificarea stărilor', () => {
  assert.equal(classify('parțial — ceva'), 'partial');
  assert.equal(classify('gata'), 'done');
  assert.equal(classify('planificat'), 'planned');
});

test('ROADMAP.md real: checklist și milestone-urile M1–M9', () => {
  const r = parseRoadmap(readFileSync(path.join(root, 'ROADMAP.md'), 'utf8'));
  assert.ok(r.checklist.length >= 5);
  assert.ok(r.checklist.some((c) => c.done));
  assert.deepEqual(r.milestones.map((m) => m.id), ['M1', 'M2', 'M3', 'M4', 'M5', 'M6', 'M7', 'M8', 'M9']);
});

test('docs/TESTING.md real: testele ABI apar ca trecute', () => {
  const t = parseTests(readFileSync(path.join(root, 'docs', 'TESTING.md'), 'utf8'));
  const abi = t.find((x) => x.id.startsWith('ABI-01'));
  assert.equal(abi?.status, 'pass');
});

test('secvențele ANSI sunt eliminate', () => {
  assert.equal(stripAnsi('\x1b[1m\x1b[33mOK\x1b[0m\r\n'), 'OK\n');
});
