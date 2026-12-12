// Rulează una dintre sarcinile permise (listă fixă) și salvează rezultatul.
import { spawn } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ROOT, STATE_DIR } from '../../../lib/project.mjs';
import { stripAnsi } from '../../../lib/parse.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const TASKS = {
  check: { args: ['scripts/check.sh'], title: 'Verificări (format, clippy, teste, build)' },
  qemu: { args: ['scripts/qemu-screenshot.sh'], title: 'Pornire DJENNER în QEMU' },
  image: { args: ['scripts/image-test.sh'], title: 'Imagine ISO bootabilă (construire + test)' },
};

let running = null;

export async function POST(request) {
  const { task } = await request.json().catch(() => ({}));
  const def = TASKS[task];
  if (!def) return Response.json({ error: 'Sarcină necunoscută.' }, { status: 400 });
  if (running) return Response.json({ error: `Rulează deja: ${TASKS[running].title}.` }, { status: 409 });

  running = task;
  const started = Date.now();
  try {
    const { code, output } = await new Promise((resolve) => {
      const child = spawn('bash', def.args, { cwd: ROOT, env: process.env });
      let out = '';
      child.stdout.on('data', (d) => (out += d));
      child.stderr.on('data', (d) => (out += d));
      child.on('error', (e) => resolve({ code: -1, output: String(e) }));
      child.on('close', (c) => resolve({ code: c, output: out }));
    });
    const result = {
      task,
      title: def.title,
      ok: code === 0,
      code,
      durationMs: Date.now() - started,
      finishedAt: new Date().toISOString(),
      output: stripAnsi(output).slice(-30000),
    };
    await mkdir(STATE_DIR, { recursive: true });
    await writeFile(path.join(STATE_DIR, `last-${task}.json`), JSON.stringify(result));
    return Response.json(result);
  } finally {
    running = null;
  }
}
