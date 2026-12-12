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
Specificația generală: [ai/protocol/DACP.md](../ai/protocol/DACP.md).

În v0.3 este implementat **formatul binar** al antetului DACP v1 (`djenner_abi::dacp`):
`Header { version, kind, flags, task_id }` de 8 octeți, eticheta IPC `SERVICE_BASE + 0x40`,
tipurile `Discover`, `Task`, `Result`, `Collab`, `Delegate`, cu decodare validată (versiune,
tip, lungime) — testat în ABI.

Garanțiile de securitate sunt date de kernel, nu de protocol:
* identitatea expeditorului = PID-ul pus de kernel în fiecare mesaj (nu poate fi falsificat);
* mandatul se verifică de kernel la fiecare acțiune (`MandateQuery` îl arată);
* **delegarea nu extinde niciodată drepturile părintelui**: un sub-agent pornit prin fabrica
  de procese moștenește mandatul părintelui și nu primește fabrica decât dacă mandatul permite
  delegarea (testele MND, PRC-03).

**Neimplementat în v0.3**: schimbul DACP efectiv între doi agenți `agent_ai` (descoperire,
sarcini delegate, rezultate). `agent_ai` poate porni / opri sub-agentul `agent_ajutor`
(acțiunile `subagent` / `opreste_subagent`), dar nu îi trimite încă sarcini DACP.
