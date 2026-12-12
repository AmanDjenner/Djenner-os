import { readFile } from 'node:fs/promises';
import { SCREENSHOT } from '../../../lib/project.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const png = await readFile(SCREENSHOT);
    return new Response(png, { headers: { 'Content-Type': 'image/png', 'Cache-Control': 'no-store' } });
  } catch {
    return new Response('Nu există încă o captură.', { status: 404 });
  }
}
