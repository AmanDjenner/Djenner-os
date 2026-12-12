// Acces la depozitul DJENNER OS (montat în container la /work).
import { readFile, stat } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { parseRoadmap, parseTests, stripAnsi } from './parse.mjs';

export const ROOT = process.env.DJENNER_ROOT ?? path.resolve(process.cwd(), '..');
export const STATE_DIR = path.join(process.env.CARGO_TARGET_DIR ?? path.join(ROOT, 'target'), 'dashboard');
export const SCREENSHOT = path.join(ROOT, 'docs', 'img', 'djenner-boot.png');
const SERIAL = path.join(ROOT, 'docs', 'img', 'djenner-boot.txt');

const run = promisify(execFile);

async function readOr(file, fallback) {
  try {
    return await readFile(file, 'utf8');
  } catch {
    return fallback;
  }
}

export async function lastRun(task) {
  const raw = await readOr(path.join(STATE_DIR, `last-${task}.json`), null);
  return raw ? JSON.parse(raw) : null;
}

export async function projectState() {
  const [roadmapMd, testingMd, serial] = await Promise.all([
    readOr(path.join(ROOT, 'ROADMAP.md'), ''),
    readOr(path.join(ROOT, 'docs', 'TESTING.md'), ''),
    readOr(SERIAL, ''),
  ]);
  let commits = [];
  try {
    const { stdout } = await run('git', ['-C', ROOT, 'log', '--pretty=format:%h%x09%ad%x09%s', '--date=format:%Y-%m-%d %H:%M', '-15']);
    commits = stdout.split('\n').filter(Boolean).map((l) => {
      const [hash, date, subject] = l.split('\t');
      return { hash, date, subject };
    });
  } catch {
    commits = [];
  }
  let screenshotTime = null;
  try {
    screenshotTime = (await stat(SCREENSHOT)).mtime.toISOString();
  } catch {
    screenshotTime = null;
  }
  return {
    ...parseRoadmap(roadmapMd),
    tests: parseTests(testingMd),
    serial: stripAnsi(serial),
    commits,
    screenshotTime,
    runs: { check: await lastRun('check'), qemu: await lastRun('qemu'), image: await lastRun('image') },
  };
}
