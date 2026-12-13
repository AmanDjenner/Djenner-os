# ADR-0016: AI Gateway, Agent Registry, Resource Manager și separarea planurilor (v0.5)

* Stare: **propusă** — implementarea a fost cerută explicit de administrator (v0.5,
  2026-12-13); detaliile de mai jos așteaptă confirmarea lui.
* Legături: ADR-0004, 0007, 0008, 0010, 0011, 0012, 0013, 0014, 0015;
  [docs/architecture/HYBRID_AI_CLOUD.md](../architecture/HYBRID_AI_CLOUD.md),
  [docs/architecture/ADR_REVIEW_v0.5.md](../architecture/ADR_REVIEW_v0.5.md)

## Context
v0.4 are abstracția de calcul (`INFER`, `BACKENDS`) și un registru de noduri construit doar
pentru afișare. v0.5 cere: un gateway AI central (concurență, rutare pe noduri, timeout,
reîncercare controlată, evidență, fără ocolire), un registru al agenților cu identitate dată
de sistem și un manager de resurse (CPU, RAM, stocare, GPU/NPU, capacitate de inferență,
încărcare), plus fundația Cyber Defense Engine (ADR-0012).

## Decizie
### 1. Patru planuri, separate
| Plan | Componente | Cine scrie | Cine citește |
|---|---|---|---|
| **Control** | consola (firul kernelului), mandate, `registru`, `resurse` | doar kernelul (expeditor 0) | consola; agenții: doar descoperire / propria identitate |
| **Agent** | procesele sub mandat (`agent_ai`, sub-agenți) | — | — |
| **Inferență** | gateway-ul (`ai`), nodurile de inferență (`llm`, …) | gateway-ul | agenții, doar prin gateway |
| **Securitate** | `secjournal` (kernel), `aparare` (inel 3) | doar kernelul; constatări prin `SecAppend` | consola, `aparare` (capabilitatea `AuditLog`) |

Agenții nu primesc niciodată capabilități ale planurilor Control sau Securitate (domeniile
protejate „audit” și „politici”, ADR-0007).

### 2. AI Gateway = serviciul `ai`, extins
Numele `ai` rămâne (compatibilitate ADR-0011/0015: `CHAT`, `SYSTEM`, `CLOSE`, `INFER`, `BACKENDS`).
* **Concurență**: cererile nu mai blochează serviciul; fiecare cerere e o mașină de stări
  (conectare → trimitere → primire), avansată într-o buclă de evenimente; răspunsul se dă pe
  capătul de răspuns păstrat. Limită: 16 cereri în lucru, 2 per proces.
* **Rutare**: pentru fiecare cerere gateway-ul cere `resurse` un nod de inferență
  (`ACQUIRE`, după backend și încărcare) și îl eliberează la final (`RELEASE`). Fără `resurse`,
  folosește nodul implicit (`llm`).
* **Timeout**: termenul cererii (`deadline_ms`, implicit 120 s) se aplică întregii cereri.
* **Reîncercare controlată**: cel mult o reîncercare, pe **alt** nod, și doar dacă nu s-a
  primit niciun octet (conexiune refuzată/închisă). Niciodată după un răspuns parțial
  (evităm dubla execuție). Nodul eșuat e raportat lui `resurse` (`NODE_DOWN`).
* **Streaming**: `INFER_START` (întoarce un număr) + `INFER_POLL` (textul nou + stare), model
  „pull”: agentul cere, gateway-ul nu trimite mesaje nesolicitate. Backend-ul: SSE de la
  serverul compatibil OpenAI.
* **Evidență**: cereri, erori, tokeni (din `usage`), timp, pe proces; `USAGE` pentru consolă.
* **Fără ocolire**: kernelul spune lui `retea` (expeditor 0, `GUARD`) ce puncte de inferență
  sunt rezervate și PID-ul gateway-ului; `retea` refuză orice alt proces care încearcă să se
  conecteze acolo și raportează tentativa în jurnalul de securitate.
* **Independență de motor**: furnizorul `openai-compat-http` acoperă llama.cpp și vLLM (același
  API); câmpul `engine` al nodului e informativ. Doar llama.cpp e testat.

**Implementare (v0.5/D)** — ce s-a construit efectiv și limitele cunoscute:
* `user/programs/src/bin/ai/gateway.rs`: fiecare pas de rețea e un apel asincron către `retea`
  (canal de răspuns propriu, `try_recv`); bucla principală așteaptă cel mult 5 ms cât timp
  există cereri în curs. Toate sloturile ocupate → cererea așteaptă un slot până la termen.
* Punctul configurat cu `ai model` e în `resurse` un nod cu gazdă goală („model-ai”); după o
  reconfigurare gateway-ul trimite `NODE_UP` (nodul revine imediat în rutare).
* Refuzurile `ACQUIRE` au un cod (`resource::acquire_error`): GPU obligatoriu inexistent →
  refuz; ocupat → așteptare; niciun nod → eroare.
* `SET_TIMEOUT` (doar kernelul; consola: `gateway termen <s>`), `USAGE` (consola: `gateway`).
  Consumul pe proces ajunge în registrul agenților (`AI_USAGE`).
* Paza (`net::GUARD`): punctele = adresa configurată, `llm:8080`, `10.0.2.100:8080`
  (redirecționarea laboratorului) și nodurile de inferență din `resurse`; `retea` rezolvă singur
  numele păzite, iar până la rezolvare porturile lor sunt refuzate celorlalte procese.
  **Limită**: paza acoperă doar punctele cunoscute de kernel; un server de model pornit de
  altcineva la o adresă necunoscută nu e păzit. Comunicarea gateway → nod nu e autentificată
  (v0.6, identitatea nodurilor).
* **Limită**: `STATUS`/`BACKENDS` interoghează serverul sincron (scurt); în acest timp
  celelalte cereri nu avansează.

### 3. Agent Registry (`registru`, inel 3, plan Control)
* **Sursa adevărului e kernelul**: la pornirea, schimbarea stării și oprirea unui proces sub
  mandat, kernelul trimite (expeditor 0) `AGENT_UP` / `AGENT_STATE` / `AGENT_DOWN` cu PID-ul,
  mandatul, numele programului, părintele, spațiul de stocare, domeniile și nodul.
* **Identitatea** = PID (unic, monoton) + mandat + spațiu de stocare, toate puse de kernel.
  Un agent nu se poate înregistra, nu se poate redenumi și nu poate modifica alt agent: etichetele
  de scriere sunt acceptate doar de la expeditorul 0; orice altă încercare e refuzată și
  raportată în jurnalul de securitate.
* Agenții (domeniul „alți agenți”) pot: `WHOAMI` (identitatea lor, așa cum o vede sistemul) și
  `DISCOVER` (agenții activi cu domeniile lor). Consola: `LIST`, `GET`.
* Resursele consumate (memorie, timp de procesor, cereri AI) sunt citite la cerere din kernel
  și din gateway, nu declarate de agent.
* DACP rămâne neschimbat (identitatea expeditorului = PID pus de kernel).

### 4. Resource Manager (`resurse`, inel 3, plan Control)
* Registrul nodurilor (`djenner_compute::cluster`), cu rolurile din HYBRID_AI_CLOUD.md
  (nod de agenți, nod de inferență, nod de control și stocare), CPU, RAM, stocare, GPU/NPU
  (doar starea reală: „neimplementat”), sloturi de inferență și încărcare.
* **Rezervări pentru agenți**: la pornirea unui agent, kernelul cere `PLACE` (RAM = limita de
  memorie a mandatului, CPU = o unitate). Dacă nodul nu are destul, pornirea e **refuzată** cu
  motivul în română. La oprire: `RELEASE`. Dacă `resurse` nu răspunde, kernelul aplică doar
  cotele mandatului (rămâne autoritatea finală) și scrie un avertisment.
* **Inferență**: `ACQUIRE` alege nodul cu cea mai mică încărcare relativă dintre cele cu backend
  disponibil și verificat; GPU preferat → CPU marcat; GPU obligatoriu → refuz explicit.
* Nodurile se adaugă / elimină din consolă (`noduri adauga`, `noduri elimina`), fără modificări
  de kernel. Un nod adăugat e **neîncrezător** (nicio autentificare până la v0.6).

### 5. Fundația Cyber Defense Engine (ADR-0012, etapele A, B și pregătirea lui C)
* `secjournal` în kernel: înregistrări `SecRecord` de 160 o, lanț SHA-256, sigilii pe serial,
  copie persistentă în `stocare`, syscall-urile 0x84–0x87, capabilitatea `AuditLog`.
* `aparare` (inel 3): detectoare deterministe, incidente, fără AI; repornit de kernel dacă
  cade. Oprirea de urgență nu depinde de el.
* Izolare (pregătire): doar acțiuni **reversibile** (observare, carantină = pauză, eliberare),
  prin capabilitatea `Containment`; răspunsul automat e **dezactivat implicit** (doar
  recomandări); nicio acțiune ireversibilă automată.

**Implementare (v0.5/E)** — serviciul `aparare` și supravegherea lui:
* `user/programs/src/bin/aparare.rs`: handle 2 = `AuditLog` (`READ`|`APPEND`), 3 =
  `Containment`; abonat prin `SecSubscribe`, citește prin `SecRead` la anunțul kernelului
  (`sec-paznic`, 100 ms). Domeniul de acces: „audit” (protejat) — niciun agent nu se conectează.
* `kernel/src/aparare.rs`: repornire la cădere (max. 5 în 60 s), politica reținută de kernel,
  oprire/pornire de către administrator, cereri cu termen de 2 s.
* La pornire, `aparare` reconstruiește incidentele din jurnalul din memorie; evenimentele până
  la ultimul `ServiceDown` emis de kernel nu declanșează acțiuni și nu sunt rescrise.
  **Limită (etapa E)**: închiderile incidentelor nu se păstrau după repornire.

**Implementare (v0.5/F)** — rezolvă limita de mai sus și adaugă: registrul persistent al
incidentelor (P1), expirarea carantinei (P2), izolarea de rețea și limitele aplicate de kernel
(`kernel/src/guard.rs`, acțiunea `Contain` 3 = izolare de rețea, P3), evenimentele pierdute
declarate (P4) și modul fără model (`compute::DISABLE`). Teste: INC-01..04, QUA-01..03,
NISO-01, LIM-01, BEH-01, LOSS-01/02, NOAI-01 (QEMU).

## Consecințe
* Două servicii noi în TCB-ul planului de control (`registru`, `resurse`); niciunul nu are
  drepturi asupra kernelului.
* Kernelul trimite mai multe mesaje la pornirea/oprirea agenților (măsurabil, rar).
* Rămân pentru v0.6: comunicarea între noduri, autentificarea lor (P4 din recenzie), plasarea
  agenților pe alte noduri, distribuirea modelelor.
