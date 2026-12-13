# Arhitectura Cyber Defense Engine (proiectare)

## 1. Principii (obligatorii)
1. AI-ul nu primește drepturi asupra kernelului și nicio capabilitate de răspuns.
2. Kernelul este autoritatea finală: orice primitivă de izolare e verificată de kernel.
3. Orice acțiune a unui agent rămâne verificată prin mandat; CDE nu are mandat (e serviciu de
   sistem), dar capabilitatea lui `Containment` refuză țintele protejate.
4. Agenții de securitate (AI) nu pot modifica sau dezactiva mecanismele de protecție: pot doar
   **propune** răspunsuri către `aparare`, care aplică politica administratorului.
5. Jurnalul de securitate e scris de kernel, doar adăugare, cu lanț de hash-uri.
6. Izolarea și oprirea de urgență funcționează fără AI și fără CDE.
7. Totul funcționează offline; modelul e local (llama.cpp, CPU obligatoriu, GPU/NPU opțional).

## 2. Componente

| Componentă | Unde rulează | Rol | Capabilități |
|---|---|---|---|
| **Sec Event Bus** (`secjournal`) | kernel | emite evenimente structurate la punctele de decizie; jurnal cu lanț de hash-uri; livrare către abonați | — (este kernelul) |
| **Containment primitives** (`contain`) | kernel | pauză / izolare / revocare / limitare / oprire pe proces sau mandat; refuză ținte protejate; fiecare apel → eveniment | — |
| **Sec Paznic** (fir `sec-paznic`) | kernel | sigilii periodice pe serial; repornește serviciile critice (`aparare`); semnalează abonații blocați | — |
| **Threat Detection + Response Engine** (`aparare`) | inel 3, serviciu critic | detectoare deterministe, linii de bază, incidente, scor de risc, scara de răspuns, politica | `AuditLog{READ,APPEND}`, `Containment`, control `retea`, client `analiza`, `intel` |
| **AI Threat Analysis** (`analiza`) | inel 3 | pachet de incident → model (schemă JSON) → clasificare, risc, explicație RO; validare | client `ai`, canal de la `aparare` — **fără** `Containment`, **fără** `AuditLog` |
| **Cyber Intelligence** (`intel`) | inel 3 | IoC, incidente, corelare, învățare din incidente, DACP v2 `Intel` | stocare (v0.4), `AuditLog{APPEND}` |
| **Digital Forensics** (`criminalistica`) | inel 3 | cronologii, pachete de dovezi sigilate, verificarea lanțului, rapoarte | `AuditLog{READ}`, stocare (v0.4) |
| **Control de rețea** | în `retea` | evenimente de conexiune; blocare / listă de permisiuni pe PID | canal de control dat de kernel doar lui `aparare` |
| **Agenți de securitate AI** (opțional) | inel 3, sub mandat cu domeniul nou `aparare` | investighează la cererea administratorului; propun răspunsuri | client `aparare` (doar interogare + propunere) |
| **Consola** | firul kernelului | `aparare`, `incidente`, `carantina`, `jurnal securitate`, `verifica jurnal`, aprobări | administrator |

## 3. Diagrama componentelor

```
                    ┌──────────────────────── administrator (consola, firul kernelului) ───────────────┐
                    │  opreste/pauza/revocare (independente)   incidente  carantina  aproba  politica  │
                    └───────────────┬──────────────────────────────┬──────────────────────────┬───────┘
KERNEL (TCB)                        │                              │ (comenzi)                │
┌───────────────────────────────────▼──────────────────────────────▼──────────────────────────▼───────┐
│ syscall · ipc · cap · mandate · process · scheduler · memory                                        │
│        │ puncte de decizie (refuzuri, revocări, excepții, limite, spawn/exit, DACP, rețea)          │
│        ▼                                                                                            │
│  ┌──────────────┐  lanț SHA-256   ┌─────────────────┐       ┌──────────────────────────────┐        │
│  │ Sec Event Bus├────────────────►│ secjournal      │◄──────┤ contain (primitive verificate)│◄──┐   │
│  └──────┬───────┘   doar adăugare └───────┬─────────┘ ev.   └──────────────────────────────┘   │   │
│         │ ipc::post (fără blocare)        │ sigilii → serial (martor extern)                   │   │
└─────────┼─────────────────────────────────┼────────────────────────────────────────────────────┼───┘
          │ AuditLog{READ}                  │ AuditLog{READ}                       Containment   │
INEL 3    ▼                                 ▼                                                    │
   ┌──────────────┐  incident   ┌────────────────┐        ┌────────────────────┐                 │
   │   aparare    ├────────────►│    analiza     ├───────►│ ai → llama.cpp CPU │ (consultativ)   │
   │ detecție +   │◄────────────┤ (schemă JSON,  │        └────────────────────┘                 │
   │ răspuns      │ clasificare │  validare)     │                                               │
   │ (politică)   ├─────────────────────────────────────────────────────────────────────────────┘
   └──┬────────┬──┘
      │        │ control rețea (canal dat de kernel)        ┌───────────────────┐
      │        └───────────────────────────────────────────►│ retea (blocare/PID)│
      │ IoC, incidente                                      └───────────────────┘
      ▼
   ┌──────────────┐   DACP v2 Intel   ┌──────────────────────┐      ┌──────────────────┐
   │    intel     │◄─────────────────►│ agenți (neverificat) │      │ criminalistica   │◄─ AuditLog{READ}
   └──────────────┘                   └──────────────────────┘      │ (doar citire)    │
                                                                    └──────────────────┘
```

## 4. Fluxuri de date

### F1 — Eveniment → detecție → incident
1. Un punct de decizie din kernel (ex. `mandate::check` refuză) construiește un `SecEvent`
   (tip, PID, mandat, câmpuri numerice, max. 96 de octeți de text **neutralizat**).
2. `secjournal::append`: număr de ordine, timp, `hash = SHA256(prev ‖ înregistrare)`; inel în
   memorie; pentru fiecare abonat, `ipc::post` fără blocare; dacă coada abonatului e plină se
   numără pierderile și, la eliberare, se emite `Gap{pierdute, prima, ultima}` — lanțul rămâne
   complet în jurnal, doar livrarea e afectată.
3. `aparare` actualizează linia de bază a programului/mandatului, rulează detectoarele
   (DETECTION_AND_RESPONSE.md), calculează scorul și deschide/actualizează un incident.

### F2 — Incident → analiză AI (opțional) → decizie
1. Peste pragul „analiză”, `aparare` trimite către `analiza` un **pachet**: evenimentele
   relevante (structurate; textele furnizate de procese sunt marcate „date nesigure” și
   delimitate), linia de bază, incidente similare din `intel`.
2. `analiza` cere modelului un JSON conform schemei (API.md §5); validează: câmpuri, enumerări,
   numerele de eveniment citate există în pachet, explicația în limite.
3. `aparare` combină: `risc_final = max(risc_reguli, risc_AI)` pentru alertare, dar acțiunile
   se aleg **doar** din politica pentru `risc_reguli` (sau `risc_final`, dacă politica permite
   explicit AI-ului să escaladeze acțiuni reversibile).
4. Fără model (oprit, deconectat, timp depășit 60 s): explicație din șabloane deterministe;
   incidentul notează „analiză AI indisponibilă”.

### F3 — Răspuns
1. `aparare` alege treapta din politica de răspuns (DETECTION_AND_RESPONSE.md §4).
2. Apel `Contain(țintă, acțiune, durată, incident)` → kernelul verifică: capabilitatea,
   ținta nu e protejată, acțiunea e permisă pentru tipul țintei, limita de rată; execută;
   emite `ContainmentAction` în jurnal (cu numărul incidentului).
3. Ireversibil (oprire, revocare definitivă): doar cu dovadă deterministă de prag „critic” sau
   cu `aproba` din consolă (fluxul ADR-0009).
4. Administratorul vede incidentul (`incidente`), poate elibera (`elibereaza`) sau confirma.

### F4 — Criminalistică
`criminalistica` citește jurnalul (interval, filtre), reconstruiește cronologia unui incident
(proces, mandat, părinte, capabilități, conexiuni, decizii), verifică lanțul de hash-uri,
sigilează un pachet de dovezi și produce raportul în română (AUDIT_AND_EVIDENCE.md).

### F5 — Intelligence
`aparare` → `intel`: IoC extrase (nume de program + hash ELF, destinații de rețea, semnături
comportamentale), rezumatul incidentului. `intel` corelează cu incidentele anterioare și
răspunde la interogări. Agenții pot trimite indicii prin DACP v2 `Intel`: intră ca
„neverificat” și nu declanșează răspunsuri până la confirmare deterministă sau de către om.

## 5. Structura directoarelor (propusă)

```
core/abi/src/
  secev.rs          # SecEvent: tipuri, codificare, câmpuri; nivel de risc
  contain.rs        # acțiuni de izolare, ținte, motive de refuz
  secapi.rs         # etichetele IPC aparare / analiza / intel / criminalistica; schema AI
core/sec/           # crate nou no_std, testabil pe host (T1)
  src/rules.rs      # detectoarele deterministe
  src/baseline.rs   # linii de bază (ferestre glisante, EWMA)
  src/score.rs      # scor și praguri
  src/policy.rs     # politica de răspuns (validare, decizie)
  src/chain.rs      # verificarea lanțului de hash-uri (folosită și de kernel)
kernel/src/
  secjournal.rs     # jurnal, lanț, abonați, sigilii
  contain.rs        # primitivele de izolare
  sectests.rs       # teste T3 SEC-J*, SEC-C*
user/programs/src/bin/
  aparare.rs  analiza.rs  intel.rs  criminalistica.rs
  atac_sondare.rs  atac_inundatie.rs  atac_scanare.rs  atac_exfil.rs
  atac_injectie.rs  atac_dacp.rs        # simulatoare (doar laborator, sub mandat)
docs/security/      # acest director
```
