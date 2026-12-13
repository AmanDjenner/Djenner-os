# ADR-0012: DJENNER Cyber Defense Engine (CDE)

* Stare: **acceptată pentru fundație** (v0.5, 2026-12-13: administratorul a cerut integrarea
  fundației — jurnal, magistrala de evenimente, monitorizare, detecție deterministă, incidente,
  pregătirea izolării). Etapele D–F (analiza AI, intel, criminalistică, agenți de securitate)
  rămân **propuse**. Proiectare inițială: 2026-12-13.
* Implementare v0.5 (testată doar în QEMU): jurnalul în kernel, `aparare` cu detectoare
  deterministe și profiluri (D16/D17), incidente persistente, carantina cu expirare, izolarea de
  rețea și limitele de resurse aplicate de kernel, evenimentele pierdute declarate, modul fără
  model. Starea pe componente: [docs/security/README.md](../security/README.md).
* Documentație: [docs/security/](../security/README.md)
* Legături: ADR-0002 (capabilități), ADR-0004 (AI în user space), ADR-0007 (mod autonom),
  ADR-0008 (mandate în kernel), ADR-0009 (aprobare, paznic), ADR-0010 (rețea), ADR-0011 (AI, DACP)

## Context
DJENNER OS v0.3.0 rulează agenți AI autonomi, cu rețea și cu un model de limbaj local. Kernelul
impune deja capabilități, mandate, cote, oprire de urgență și revocare. Lipsesc însă:
* un **jurnal de securitate** protejat (azi: un inel de 256 de linii text, volatil, fără
  integritate; procesele pot scrie linii cu newline și pot alege nivelul și subsistemul —
  vezi [GAP_ANALYSIS.md](../security/GAP_ANALYSIS.md));
* **detecția** comportamentelor anormale (azi: doar refuzuri punctuale ale mandatului);
* **răspunsul** automat gradual (azi: doar PAUSE/STOP pe mandat, manual, din consolă);
* **memoria incidentelor** și **criminalistica** (reconstrucția și păstrarea dovezilor).

Atacurile asistate de AI (sondare adaptivă rapidă, evitarea pragurilor, injecție de prompt în
datele analizate de un model) cer o apărare care **nu depinde** de un model AI pentru decizii
critice, dar îl poate folosi pentru corelare și explicații.

## Decizie
1. **Kernelul rămâne autoritatea finală.** CDE este apărare în profunzime: dacă CDE lipsește,
   cade sau e compromis, mandatele, capabilitățile, cotele și oprirea de urgență funcționează
   exact ca în v0.3.
2. **Jurnal de securitate în kernel** (`secjournal`): evenimente structurate (nu text liber),
   numerotate, cu lanț de hash-uri (SHA-256), doar adăugare. Nu există niciun syscall care
   modifică sau șterge o înregistrare. Citirea cere capabilitatea `AuditLog` cu `READ`; adăugarea
   de constatări cere `AuditLog` cu dreptul `APPEND`, iar kernelul pune identitatea autorului.
   Agenții nu pot primi `AuditLog` (domeniul „audit” e protejat, ADR-0007).
3. **Detecție deterministă în spațiul utilizator** (serviciul `aparare`): reguli și praguri
   testabile pe host, linii de bază pe program/mandat, scoruri de risc. Funcționează fără AI
   și fără internet.
4. **Analiza AI este consultativă** (serviciul `analiza`): corelare, clasificare, explicație în
   română, prin serviciul `ai` (CPU obligatoriu; GPU/NPU opțional, transparent pentru CDE).
   Ieșirea e constrânsă de o schemă JSON, validată (evenimentele citate trebuie să existe) și
   **nu poate coborî** riscul stabilit de reguli. AI-ul nu primește nicio capabilitate de răspuns.
5. **Răspuns autonom gradual** (`aparare` + primitive noi în kernel): observă → alertă →
   limitare → carantină (pauză) → izolare de rețea → revocare → oprire. Primitivele de izolare
   sunt syscall-uri noi, verificate de kernel, accesibile doar prin capabilitatea nouă
   `Containment`, deținută doar de `aparare`. Kernelul refuză orice țintă protejată (fire ale
   kernelului, servicii de bază, consola, oprirea de urgență, `aparare` însăși).
   Acțiunile ireversibile cer dovezi deterministe sau aprobarea administratorului, conform
   **politicii de răspuns** stabilite de administrator (nu de AI).
6. **Cyber Intelligence** (serviciul `intel`): indicatori de compromitere (IoC), incidente,
   corelare între incidente, învățare **fără antrenare neuronală** (praguri propuse,
   aprobate de administrator; rezumate de incidente ca exemple pentru analiză). Schimbul între
   agenți prin DACP v2 (`Intel`), cu identitate pusă de kernel; IoC-urile primite de la agenți
   sunt „neverificate” până la confirmare.
7. **Criminalistică** (serviciul `criminalistica`, doar citire): cronologii, pachete de dovezi
   sigilate (interval de înregistrări + capătul lanțului de hash-uri), verificarea lanțului,
   rapoarte în română. Persistența pe disc depinde de virtio-blk (v0.4).
8. **Independența opririi de urgență**: `opreste`, `pauza` și revocarea din consolă rămân în
   firul kernelului; CDE nu le poate dezactiva, întârzia sau ocoli. Administratorul poate opri CDE.

## Alternative respinse
* **Detecție în kernel**: ar crește TCB-ul cu euristici; kernelul doar emite evenimente și
  execută primitive verificate.
* **AI cu drept de răspuns direct**: un model poate fi păcălit (injecție în datele analizate)
  sau poate halucina (observat în v0.3: afirmații false despre acțiuni). Inacceptabil pentru
  acțiuni ireversibile.
* **Jurnal ca serviciu în spațiul utilizator**: un serviciu compromis l-ar putea rescrie;
  integritatea trebuie garantată de kernel.

## Consecințe
* Cost: emiterea evenimentelor pe căi fierbinți (syscall, IPC) — trebuie măsurat (IPC-01).
* TCB-ul crește cu `secjournal` (hash, inel, abonați) și `contain` (primitive) — cod mic, testat.
* Fără disc (v0.3), dovezile se pierd la repornire; singurul martor extern este ieșirea serială
  (sigilii periodice). Persistența cere v0.4.
* Fără IOMMU, un driver compromis (`retea`, DMA) poate scrie în memoria kernelului, deci și în
  jurnal — risc rezidual documentat (THREAT_MODEL.md).
* Numerele de syscall 0x84–0x8A vor fi alocate; testul SYS care tratează 0x84 ca necunoscut
  trebuie actualizat la implementare.
* (v0.5) Izolarea de rețea și limitele de conexiuni/cereri AI sunt verificate de kernel pe drumul
  IPC (`guard::check_send`), doar pentru procesele cu mandat și doar spre serviciile din
  domeniul „rețea locală”; cost măsurat indirect (suita QEMU neschimbată ca durată).
