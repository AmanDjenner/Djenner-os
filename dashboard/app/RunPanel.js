'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';

const EXPLAIN = {
  check:
    'Verific dacă tot codul este scris corect: formatare, avertismente, cele 24 de teste ale interfețelor și compilarea pentru kernel și bootloader.',
  qemu:
    'Pornesc DJENNER OS într-un calculator virtual (QEMU) cu firmware UEFI, aștept să afișeze ecranul, fac o captură și închid mașina.',
};

function Result({ run }) {
  if (!run) return <p className="muted">Nu a rulat încă.</p>;
  const when = new Date(run.finishedAt).toLocaleString('ro-RO');
  return (
    <div>
      <p className={run.ok ? 'ok' : 'bad'}>
        {run.ok ? '✔ Reușit' : `✘ Eșuat (cod ${run.code})`} · {(run.durationMs / 1000).toFixed(1)} s · {when}
      </p>
      <details>
        <summary>Ieșirea completă</summary>
        <pre className="log">{run.output}</pre>
      </details>
    </div>
  );
}

export default function RunPanel({ task, label, initial }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [run, setRun] = useState(initial);
  const [error, setError] = useState(null);

  async function start() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ task }),
      });
      const data = await res.json();
      if (!res.ok) setError(data.error ?? 'Eroare necunoscută.');
      else setRun(data);
      router.refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <div className="row">
        <h3>{label}</h3>
        <button onClick={start} disabled={busy}>
          {busy ? 'Rulează…' : 'Rulează'}
        </button>
      </div>
      <p className="explain">{EXPLAIN[task]}</p>
      {error && <p className="bad">{error}</p>}
      <Result run={run} />
    </div>
  );
}
