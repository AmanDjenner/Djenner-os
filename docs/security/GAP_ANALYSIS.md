# Analiza situației: ce există în v0.3.0 și ce lipsește

Analiză făcută pe codul din `main` (commit 0950f87), nu doar pe documentație.

## 1. Mecanisme existente, utilizabile de CDE

| Mecanism | Unde | Verificat de | Folosire în CDE |
|---|---|---|---|
| Capabilități nefalsificabile, drepturi doar descrescătoare, revocare pe arbore | `kernel/src/cap.rs`, `core/abi/src/cap.rs` | CAP-01, testul ABI `restrict_nu_adauga…` | baza tuturor primitivelor noi |
| Izolare: spații de adrese, inel 3, NX, W^X, SMEP/SMAP | `memory.rs`, `process.rs` | USR-02, USR-03, atacurile `attack_*` | sursă de evenimente „excepție în inel 3” |
| Mandate în kernel: domenii, limite, regim, delegare doar descrescătoare | `kernel/src/mandate.rs` | MND-*, DACP-02 | sursă de evenimente „decizie de mandat”; țintă pentru carantină |
| Oprire de urgență: PAUSE / RESUME / STOP cu revocare | `mandate::pause/resume/stop`, `cap::revoke_mandate` | MND-K2, AGT-03 | rămâne independentă; CDE o folosește prin primitive noi |
| Paznicul mandatelor (expirare) | `mandate::start_watchdog` | MND-K3 | model pentru firul `sec-paznic` |
| Aprobare umană în regim standard (120 s) | ADR-0009 | ADM-01 | răspunsurile ireversibile cer aprobare |
| Cote: memorie, procese, acțiuni, durată | `mandate.rs`, `process.rs` | MND-K1 | evenimente „limită atinsă” |
| Rețea izolată (lab intern), socket-uri pe PID, 8/proces, 32 total, jurnal conexiuni | `retea.rs`, docker-compose | NET-05, NET-06 | evenimente de rețea; blocare pe PID |
| AI în spațiul utilizator, conversații pe PID, CONFIG doar de la kernel | `ai.rs` | AI-01…AI-05 | backend pentru `analiza` |
| Runtime de agent: acțiuni verificate, „ATENȚIE” pentru afirmații false ale modelului | `agent_ai.rs` | AGT-01…04 | sursă de semnale „model vs. realitate” |
| DACP: identitate pusă de kernel, sub-mandat verificat | `dacp.rs`, `agent_lucrator.rs` | DACP-01/02 | canal pentru schimbul de informații |
| Jurnalul kernelului: serial + inel de 256 de linii | `kernel/src/log.rs` | — | **nu** e jurnal de securitate (vezi 2) |
| `ipc::post` (mesaje ale kernelului, expeditor 0), `ipc::retain` | `ipc.rs` | IPC-*, AI-04 | livrarea evenimentelor către abonați |

## 2. Probleme găsite la analiză (nereparate în această etapă)

| # | Problemă | Dovadă | Gravitate | Unde se rezolvă |
|---|---|---|---|---|
| G1 | **Linii falsificabile în jurnal**: `Syscall::Log` acceptă text cu `\n`; un proces poate scrie linii care arată ca ale kernelului (prefix de timp, nivel, „svc:”) | `kernel/src/syscall.rs` (Log: doar UTF-8 + `[nume#pid]` la început); răspunsurile multi-linie ale agenților apar deja ca linii fără prefix în jurnalul serial | ridicată pentru criminalistică | v0.5-A: neutralizarea `\n`/caracterelor de control; jurnalul de securitate structurat |
| G2 | Un proces alege liber nivelul și subsistemul (poate scrie ca „Eroare / Securitate”) | idem, argumentele `a[0]`, `a[1]` | medie | v0.5-A: subsistemul din spațiul utilizator e forțat la `Services`; nivelul plafonat |
| G3 | `ObjectKind::AuditLog` e definit, dar **nu există niciun obiect de audit**; `docs/kernel/SECURITY_MODEL.md` descrie un audit append-only | `grep AuditLog kernel/src` → doar textul domeniilor protejate | ridicată (documentație care promite mai mult decât codul) | v0.5-A: `secjournal`; documentul se corectează la implementare |
| G4 | „Oprire automată la anomalii” apare în tabelul de amenințări, dar **nu există** (doar limite și expirare) | `docs/kernel/SECURITY_MODEL.md`; nicio logică de anomalii în `mandate.rs` | medie | v0.5-B/C |
| G5 | Jurnalul e volatil și fără integritate (inel de 256 de linii, pierdut la repornire) | `log.rs: RING_CAPACITY = 256` | ridicată | v0.5-A (lanț de hash-uri), v0.4 (disc) |
| G6 | Fără IOMMU: `retea` are DMA și ar putea scrie în memoria kernelului | ADR-0010 | ridicată (risc rezidual) | după v0.5 (VT-d) |
| G7 | `HandleRevoke` nu atinge capabilitățile din mesajele aflate în cozi | `docs/kernel/SECURITY_MODEL.md` (limitare cunoscută) | medie | v0.5-C: carantina golește cozile procesului |
| G8 | Serviciile căzute nu sunt repornite (CDE ar dispărea definitiv) | SVC-02 | medie | v0.5-B: repornire de către kernel pentru serviciile marcate „critice” |
| G9 | Textul modelului poate imita înregistrări de sistem (observat: „[delega … → executată]”) | demonstrația din v0.3.0, `docs/img/djenner-dacp.png` | medie (inducere în eroare) | există semnalare euristică; CDE: semnal `ModelClaimMismatch` |
| G10 | Planul de Control (propuneri, politici) e descris în ADR-0004, dar nu există | `security/README.md`, lipsa codului | — | v0.5 (aceeași etapă ca politica de răspuns) |

### Starea constatărilor după v0.4 (nicio constatare eliminată)
| # | Stare la v0.4 | Dovadă |
|---|---|---|
| G1 | **reparat**: textul proceselor e neutralizat (`\n` → `⏎`, caractere de control → `·`) | STO-04 |
| G2 | **parțial**: subsistemul e forțat la „Servicii”; nivelul (ex. „Eroare”) e încă ales de proces | STO-04 (subsistem); nivel: deschis |
| G3 | deschis (niciun obiect de audit în kernel) | — |
| G4 | deschis | — |
| G5 | **parțial**: jurnal persistent cu lanț SHA-256 și carantină (`stocare`), verificat la fiecare montare; dar protejat de un serviciu din inelul 3, nu de kernel, iar capătul lanțului nu e sigilat în afara discului (modificarea ultimei înregistrări nu e detectabilă) | STO-06, PER-01 |
| G6 | deschis; **se extinde**: și `stocare` are DMA fără IOMMU | ADR-0013 |
| G7–G10 | deschise | — |

Riscuri noi introduse de v0.4: discul de date nu e criptat (oricine are imaginea citește
memoria agenților); `stocare` e un punct unic de încredere pentru integritatea jurnalului.

## 3. Ce lipsește pentru CDE

* Evenimente de securitate structurate, emise de kernel la punctele de decizie.
* Jurnal protejat (doar adăugare, lanț de hash-uri, sigilii, abonați cu presiune inversă).
* Primitive de izolare pe **proces** (azi doar pe mandat): pauză, izolare de rețea, revocare
  selectivă, limitare, oprire — cu ținte protejate refuzate de kernel.
* Control de rețea pe PID în `retea` (blocare, listă de permisiuni), accesibil doar CDE.
* Detectoare, linii de bază, scoruri, incidente.
* Analiză AI cu schemă și validare; mod fără AI.
* Bază IoC și incidente; persistență (depinde de v0.4).
* Cronologii, pachete de dovezi, rapoarte.
* Simulatoare de atac pentru teste (doar în laborator).
