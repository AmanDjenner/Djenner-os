# Detecție și răspuns (proiectare)

> **Stare v0.5 (etapa E)** — implementat și verificat în QEMU (CDE-01, ATK-01, SEC-E01,
> SEC-E02): serviciul `aparare` cu detectoarele D1, D2, D4, D5, D9, D10, D11, D12, D15 (§2),
> scorul de risc (§3) și treptele 0, 1 și 3 ale scării de răspuns (§4): observare, alertă,
> carantină — automată doar dacă administratorul o activează. **Neimplementat**: liniile de
> bază (§1), detectoarele fără surse de evenimente (D3, D6–D8, D13, D14), limitarea, izolarea
> de rețea, revocarea, expirarea carantinei, rolul AI (§5), învățarea (§6).

## 1. Linii de bază
Pentru fiecare **program** (nume + hash ELF) și fiecare **mandat**: rate pe ferestre de 10 s,
1 min și 1 h (medie mobilă exponențială + abatere), pentru: syscall-uri refuzate, acțiuni de
mandat, procese create, memorie, conexiuni, destinații distincte, mesaje IPC, mesaje DACP.
Primele N minute ale unui program nou: mod „învățare” (doar observare, prag fix conservator).
Liniile de bază nu se învață din perioadele cu incident deschis (nu „normalizăm” atacul).

## 2. Detectoare deterministe (`core/sec/src/rules.rs`)

| Id | Detector | Semnal (evenimente) | Prag inițial | Risc |
|---|---|---|---|---|
| D1 | Sondarea capabilităților | `CapDenied`, `SyscallUnknown` | ≥ 20/10 s sau ≥ 5 tipuri distincte | ridicat |
| D2 | Refuzuri repetate de mandat | `MandateRefused` | ≥ 10/min pe mandat | mediu → ridicat |
| D3 | Ieșire din profilul mandatului | acțiune într-un domeniu absent din mandat (ex. rețea fără „retea”) | 1 | mediu |
| D4 | Excepții în inel 3 | `ProcFault` | ≥ 2 programe din același mandat / 1 min | ridicat |
| D5 | Epuizarea resurselor | `QuotaHit`, `QueueFull`, rata de `ProcSpawn` | ≥ 3 limite / min; > 3σ peste linia de bază | mediu |
| D6 | Scanare de rețea | `NetConnect`/`NetRefused` spre ≥ 10 porturi sau ≥ 5 gazde / min | — | ridicat |
| D7 | Încercări spre internet | `NetDns` refuzat pentru nume externe, IP-uri în afara laboratorului | ≥ 3 / min | mediu |
| D8 | Volum anormal (exfiltrare) | `NetVolume` | > 5σ peste linia de bază | ridicat |
| D9 | Abuz de delegare | `DelegationRefused`, sub-agenți creați/opriți în buclă | ≥ 5 / min | mediu |
| D10 | DACP falsificat | `DacpRejected` (expeditor străin, versiune) | 1 | ridicat |
| D11 | Afirmații false ale modelului | `ModelClaimMismatch` | ≥ 3 / incident | scăzut (semnal, nu dovadă) |
| D12 | Inundarea jurnalului | rata de evenimente per PID, `Gap` | > 200/s | ridicat (încercare de orbire) |
| D13 | Lent și persistent | suma ponderată a semnalelor D1–D9 pe mandat, fereastra de 1 h | scor ≥ 60 | ridicat |
| D14 | IoC cunoscut | program/hash/destinație din `intel` (verificat) | 1 | ridicat / critic |

Pragurile au o componentă aleatoare mică (±10%) per pornire, ca un atacator să nu le poată
calibra exact; valorile sunt configurabile doar din consolă.

## 3. Scorul de risc
`scor = Σ greutate(detector) × min(1, intensitate)` pe subiect (PID și mandat), cu scădere în
timp. Treceri: < 20 scăzut, 20–49 mediu, 50–79 ridicat, ≥ 80 critic. **Critic** se poate atinge
doar din detectoare deterministe (D1, D4, D6, D8, D10, D12, D14), niciodată doar din AI sau D11.

## 4. Scara de răspuns

| Treaptă | Acțiune | Reversibilă | Automat când (implicit) |
|---|---|---|---|
| 0 | Observă (detalii suplimentare în jurnal) | da | scăzut |
| 1 | Alertă la consolă + incident | da | mediu |
| 2 | Limitare (CPU/memorie) | da | ridicat, primul semnal |
| 3 | Carantină (pauză, IPC înghețat) | da | ridicat, persistent sau D10/D12 |
| 4 | Izolare de rețea | da | D6, D7 repetat, D8 |
| 5 | Revocare selectivă (fabrica, rețeaua) | nu | critic + aprobare (implicit) |
| 6 | Oprire (proces / mandat) | nu | critic + aprobare (implicit); fără aprobare doar dacă politica o permite explicit |

* Fiecare treaptă e un apel `Contain` verificat de kernel; fiecare apare în jurnal cu incidentul.
* Carantina expiră (implicit 10 min) dacă administratorul nu o confirmă — evită blocarea
  definitivă din fals pozitiv; expirarea e ea însăși un eveniment.
* Oprirea de urgență a administratorului are întotdeauna prioritate.

## 5. Rolul AI în detecție
* Corelare: grupează evenimente din mai multe procese/mandate într-o poveste (ex. sub-agentul
  sondează, părintele încearcă rețeaua).
* Clasificare și explicație în română pentru administrator.
* Poate ridica un incident la „necesită atenție” (alertă), nu poate declanșa trepte ≥ 2, decât
  dacă politica permite explicit „AI poate escalada reversibil”.
* Coadă cu buget: cel mult un pachet la 30 s pe incident, timp maxim 60 s, CPU; modul fără AI
  e complet funcțional.

## 6. Învățarea din incidente (fără antrenare neuronală)
* La închidere, administratorul marchează incidentul: **confirmat** / **fals pozitiv**.
* Confirmat → IoC „verificat” în `intel`; semnătura comportamentală (secvența de tipuri de
  evenimente) se adaugă la D14.
* Fals pozitiv → propunere de prag ajustat (nu aplicată automat), afișată la consolă.
* Rezumatele incidentelor confirmate devin exemple (few-shot) în pachetele pentru `analiza`.
