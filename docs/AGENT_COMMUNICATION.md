# Comunicarea cu agenții și între agenți (v0.3)

## 1. Administrator ↔ agent: canalul de conversație
* Creat de kernel la `porneste <agent> --mandat <ID>` / `agent nou`; agentul primește doar
  dreptul `RECV` (nu poate iniția mesaje spre consolă, doar răspunde la cereri).
* Comenzi: `spune <PID> <mesaj>` (5 s), `vorbeste <PID> <mesaj>` (până la 180 s, **orice tastă
  anulează așteptarea** — consola și `opreste` rămân disponibile), `istoric <PID>`,
  `conversatie <PID>`, `inchide conversatie <PID>`.
* Fiecare mesaj apare în jurnal („consolă → agent_ai#58: …” și răspunsul).
* `agent_ai` interpretează: `/sarcina <text>`, `/istoric`, `/conversatie`, `/inchide`; orice
  alt text este trimis modelului și răspunsul vine cu prefixul `[model]`.

## 2. Agent ↔ model: serviciul `ai`
Protocolul și limitele: [AI_RUNTIME.md](AI_RUNTIME.md). Conversațiile sunt identificate de
perechea (PID pus de kernel în antetul mesajului, număr) — un proces nu poate citi, continua
sau închide conversația altuia (testul AI-04). Conectarea la `ai` cere domeniul „rețea” în
mandat (testul AGT-02).

## 3. Agent ↔ agent: DACP
Specificația generală: [ai/protocol/DACP.md](../ai/protocol/DACP.md). Implementarea v1:
`djenner_abi::dacp` (format), `agent_lucrator` (sub-agent), acțiunea `delega` din `agent_ai`.

### Formatul
Un mesaj DACP este un apel IPC cu eticheta `SERVICE_BASE + 0x40`; conținutul începe cu
antetul de 8 octeți `versiune(1) tip stare lungime sarcină:u32`, urmat de cel mult 255 de
octeți UTF-8. Tipuri: `Discover`, `Task`, `Result`, `Collab`, `Delegate`. `stare` = 0
(reușită) sau codul `ErrorCode` al kernelului. Decodarea validează versiunea, tipul,
lungimea și UTF-8.

### Fluxul delegării
```
agent_ai (mandat: lucru, rețea, agenți; delegare: da)
  1. channel_create → (capătul meu, capătul lui)
  2. ProcessCreate("agent_lucrator", [capătul lui], sub-mandat)
       sub-mandat = doar „lucru”, 20 acțiuni, ≤120 s, 2 MiB, 1 proces, fără ireversibil
       kernelul: can_delegate(părinte, sub-mandat) — altfel refuz (PermissionDenied)
  3. DISCOVER  → RESULT „rol=lucrator;actiuni=…;domenii=1;actiuni_max=20;s=120;mib=2;…;delegare=nu”
       identitate: PID-ul expeditorului e pus de kernel → fixat pentru restul sesiunii
       mandat: valorile raportate (din MandateQuery, deci de la kernel) = sub-mandatul cerut
       altfel: sub-agentul e oprit, delegarea e raportată ca eșuată
  4. TASK „memorie 256” → sub-agentul execută prin syscall-uri; kernelul verifică sub-mandatul
  5. RESULT (stare, text) → episod în memoria lui agent_ai → contextul modelului → raport
```

### Garanții
* **Delegarea nu extinde drepturile**: sub-mandatul e verificat de kernel față de mandatul
  părintelui (domenii, ireversibil, limite rămase, regim); sub-agentul nu primește fabrica
  de procese, deci nu poate delega mai departe (`Delegate` → refuzat).
* Identitatea: expeditorul fiecărui mesaj e pus de kernel; sub-agentul acceptă doar primul
  expeditor (părintele), răspunsurile străine sunt refuzate de ambele părți.
* Oprirea de urgență a mandatului părinte oprește și sub-agenții (sub-mandatele sunt legate).
* Cotele sunt impuse de kernel: o sarcină peste sub-mandat (ex. 8 MiB din 2) e refuzată.

Teste: DACP-01 (descoperire, identitate, mandat), DACP-02 (sarcini, refuzuri, mesaje
invalide, delegare mai largă refuzată de kernel), AGT-04 (modelul alege `delega`, sub-agent
verificat, sub-sarcină executată, raport).

### Neimplementat (v0.3)
* Colaborare între doi agenți AI egali (doar părinte → sub-agent).
* Streaming-ul răspunsurilor modelului (răspunsul vine întreg).
