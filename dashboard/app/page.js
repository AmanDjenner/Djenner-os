import { projectState } from '../lib/project.mjs';
import RunPanel from './RunPanel';

export const dynamic = 'force-dynamic';

const STATUS = {
  done: { label: 'gata', cls: 'pill done' },
  partial: { label: 'parțial', cls: 'pill partial' },
  planned: { label: 'planificat', cls: 'pill planned' },
  pass: { label: 'trece', cls: 'pill done' },
  defined: { label: 'definit', cls: 'pill planned' },
};

export default async function Home() {
  const s = await projectState();
  const done = s.milestones.filter((m) => m.status === 'done').length;
  const partial = s.milestones.filter((m) => m.status === 'partial').length;
  const progress = Math.round(((done + partial * 0.5) / Math.max(s.milestones.length, 1)) * 100);
  const passing = s.tests.filter((t) => t.status === 'pass').length;

  return (
    <main>
      <header>
        <h1>DJENNER OS</h1>
        <p className="muted">Centru de control · sistem de operare AI-native · microkernel propriu, fără Linux/Windows</p>
      </header>

      <section className="stats">
        <div className="stat"><b>{progress}%</b><span>progres v0.1</span></div>
        <div className="stat"><b>{done}/{s.milestones.length}</b><span>etape gata{partial ? ` (+${partial} parțial)` : ''}</span></div>
        <div className="stat"><b>{passing}/{s.tests.length}</b><span>teste care trec</span></div>
        <div className="stat"><b>{s.commits.length}</b><span>commit-uri recente</span></div>
      </section>

      <section className="grid">
        <RunPanel task="qemu" label="Pornește DJENNER în QEMU" initial={s.runs.qemu} />
        <RunPanel task="check" label="Verificări automate" initial={s.runs.check} />
        <RunPanel task="image" label="Construiește și testează ISO-ul" initial={s.runs.image} />
      </section>

      <section className="grid">
        <div className="card">
          <h2>Ecranul sistemului</h2>
          {s.screenshotTime ? (
            <>
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img className="screen" src={`/api/screenshot?t=${encodeURIComponent(s.screenshotTime)}`} alt="Ecranul DJENNER OS în QEMU" />
              <p className="muted">Captură din {new Date(s.screenshotTime).toLocaleString('ro-RO')}</p>
            </>
          ) : (
            <p className="muted">Nu există încă o captură. Apăsați „Rulează” la pornirea în QEMU.</p>
          )}
        </div>
        <div className="card">
          <h2>Jurnal serial (diagnostic)</h2>
          <pre className="log">{s.serial || 'Gol.'}</pre>
        </div>
      </section>

      <section className="card">
        <h2>Etapele v0.1</h2>
        <table>
          <thead><tr><th>#</th><th>Etapă</th><th>Criteriu de acceptare</th><th>Stare</th></tr></thead>
          <tbody>
            {s.milestones.map((m) => (
              <tr key={m.id}>
                <td>{m.id}</td>
                <td>{m.name}</td>
                <td className="muted">{m.criteria}</td>
                <td><span className={STATUS[m.status].cls} title={m.state}>{STATUS[m.status].label}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="grid">
        <div className="card">
          <h2>Teste</h2>
          <table>
            <tbody>
              {s.tests.map((t) => (
                <tr key={t.id}>
                  <td>{t.id}</td>
                  <td className="muted">{t.test}</td>
                  <td><span className={STATUS[t.status].cls}>{STATUS[t.status].label}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="card">
          <h2>Fundația (etapa 0)</h2>
          <ul className="check">
            {s.checklist.map((c, i) => (
              <li key={i} className={c.done ? 'ok' : 'muted'}>{c.done ? '✔' : '○'} {c.text}</li>
            ))}
          </ul>
          <h2>Istoric</h2>
          <ul className="commits">
            {s.commits.map((c) => (
              <li key={c.hash}><code>{c.hash}</code> <span className="muted">{c.date}</span> {c.subject}</li>
            ))}
          </ul>
        </div>
      </section>
    </main>
  );
}
