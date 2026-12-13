# Runtime-ul AI al DJENNER OS (v0.3)

Decizia: [ADR-0011](adr/0011-serviciul-ai-si-runtime-ul-de-agent.md). Rețeaua: [NETWORK_ARCHITECTURE.md](NETWORK_ARCHITECTURE.md).

DJENNER OS vorbește cu un **model de limbaj real**, care rulează local pe calculatorul gazdă
(llama.cpp server, modelul Qwen2.5-3B-Instruct cuantizat Q4_K_M). Nu există niciun model
simulat. Agenții vechi (`agent_demo`, `agent_standard`, `agent_autonom`) **nu** sunt AI:
răspund programat și sunt etichetați ca atare.

## Componentele (separate)

| Componentă | Unde | Ce face | Ce NU face |
|---|---|---|---|
| Modelul de limbaj | containerul `llm` (llama.cpp), pe gazdă | generează text / un pas JSON | nu execută nimic, nu vede kernelul |
| Serviciul `ai` | `user/programs/src/bin/ai.rs`, inelul 3 | client HTTP spre model peste `retea`; conversații separate pe (PID, număr); context limitat; erori în română | nu execută acțiuni; nu are mandat de acordat |
| Runtime-ul de agent `agent_ai` | `user/programs/src/bin/agent_ai.rs`, inelul 3, sub mandat | planificator (pași ceruți modelului), motor de execuție (syscall/IPC), memorie (episoade, fapte), raport | nu își poate schimba mandatul; nu creează capabilități |
| Kernelul | `kernel/` | verifică **fiecare** acțiune față de mandat și capabilități; oprire de urgență | nu interpretează textul modelului |

## Fluxul unei sarcini

```
administrator ── agent nou ──► kernel: mandat (regim, domenii, limite) + pornește agent_ai
                                  │ capabilități: DIRECTOR (+FABRICĂ doar cu delegare) + canal de conversație
agent_ai ── /sarcina ──► planificator
   ┌──────────────────────────────────────────────────────────────────────┐
   │ 1. cere modelului un pas (serviciul ai, MODE_STEP, schemă JSON impusă) │
   │ 2. {"gand","actiune","argument"}; acțiunea ∈ vocabularul închis       │
   │ 3. motorul de execuție → syscall / IPC → kernelul verifică mandatul   │
   │ 4. rezultatul REAL (executată / refuzată / eșuată) → episod în memorie │
   │ 5. rezultatul se întoarce modelului; după un eșec, în regim autonom,   │
   │    runtime-ul cere o alternativă; repetarea aceleiași acțiuni e oprită │
   └──────────────── până la „gata” sau 8 pași ────────────────────────────┘
raport: acțiunile executate efectiv (din memorie) separat de textul modelului
```

Vocabularul închis (`djenner_abi::ai::ACTIONS`): `stare_sistem`, `jurnal`, `memorie`, `ping`,
`dns`, `delega`, `opreste_subagent`, `mandat`, `gata`. `delega` trimite o sub-sarcină, prin
DACP, unui sub-agent `agent_lucrator` pornit sub un sub-mandat mai restrâns (vezi
AGENT_COMMUNICATION.md). Orice altceva este înregistrat ca
„propusă” și **nu** se execută. Schema JSON e transmisă serverului (`response_format`), deci
modelul nu poate genera un pas în afara ei.

### Textul modelului ≠ acțiuni executate
* Raportul are două părți: „Acțiuni executate efectiv (verificate de kernel)” — construită din
  memoria runtime-ului, cu rezultatul întors de kernel — și „Raportul modelului (text generat,
  nu acțiuni)”.
* În conversația liberă (`vorbeste`), răspunsul apare cu prefixul `[model]`.
* **Verificarea afirmațiilor**: dacă textul modelului (în conversație sau în raport) pretinde
  ca făcută o acțiune (`delega`, `ping`, `dns`, `memorie`, `jurnal`, `stare_sistem`,
  `opreste_subagent`) care nu apare executată în memoria runtime-ului, se adaugă
  „ATENȚIE (verificare runtime): …” și o linie în jurnal. Observat real: modelul de 3B a scris
  „[delega „ping google.ro” → executată …]” imitând formatul istoricului, fără nicio acțiune.
  Verificarea e euristică (după cuvinte); sursa de adevăr rămâne `istoric`.

![delegare DACP și afirmație falsă semnalată](img/djenner-dacp.png)
* `istoric <PID>` arată episoadele reale și faptele verificate.

## Memoria agentului (fundația „Local Learning Engine”)
* **Episodică** (`learn::Episode`): acțiune, argument, rezultat (executată / refuzată / eșuată /
  propusă), detaliu, moment.
* **Semantică** (`learn::Fact`): fapte verificate de runtime (ex. adresa `llm`, „`llm` răspunde
  la ping”, „numele X nu există în rețea”). Faptele intră în instrucțiunile modelului.
* **Persistentă (v0.4, ADR-0014)**: episoadele, faptele, conversația și ultimul raport se
  salvează în spațiul de stocare al agentului (`agent/<numele mandatului>`, fișierele
  `memorie/*`) și se recuperează la repornire („memorie recuperată după repornire: …” în
  jurnal). Faptele recuperate sunt marcate „neconfirmat în această sesiune” până la o nouă
  verificare; episoadele vechi apar în instrucțiuni ca „experiență din sesiunile anterioare”,
  **separat** de acțiunile sesiunii (raportul și verificarea afirmațiilor folosesc doar
  sesiunea curentă). Limite: 200 de episoade, 100 de fapte, 40 de replici.
* Identitatea = numele mandatului: doi agenți cu același nume de mandat au aceeași memorie.
  Sub-agenții delegați nu au spațiu de stocare.
* Schimb controlat: doar la comanda administratorului (`/partajeaza <fișier> <agent>`), doar
  citire, jurnalizat; modelul nu are acțiuni pe fișiere.
* **Nu există învățare neuronală**: modelul nu este antrenat sau ajustat. „Învățarea” înseamnă
  doar fapte și episoade folosite ca context.

## Serviciul `ai` (protocolul `djenner_abi::ai`)
| Etichetă | Cerere | Răspuns |
|---|---|---|
| `SYSTEM` | `conv:u32` (0 = nouă) + instrucțiuni | `conv:u32` |
| `CHAT` | `conv:u32 max_tokens:u16 mod:u8` + text (`mod` 0 = text, 1 = pas JSON) | `conv:u32` + text |
| `CLOSE` | `conv:u32` | — |
| `STATUS` | — | text: model, server, contoare |
| `CONFIG` | `port:u16` + gazdă — **acceptat doar de la kernel** (expeditor 0, comanda `ai model`) | — |

Limite: context ≈ 6000 de caractere (ultimele mesaje), 4 conversații pe proces, 64 în total,
răspuns HTTP ≤ 64 KiB, termen 120 s pe cerere, conectare TCP 5 s, `max_tokens` între 16 și
1024. Un mesaj fără răspuns nu rămâne în context. Temperatura: 0 pentru pași (determinist),
0,2 pentru conversație. Fără streaming în v0.3 (răspunsul vine întreg).

## Schimbarea modelului fără a modifica kernelul
* Alt fișier GGUF: puneți-l în `models/` și porniți `DJENNER_MODEL=<fișier>.gguf docker compose up -d llm`.
* Alt server compatibil OpenAI în laborator: `ai model <gazdă> <port>` în consolă.
* Kernelul nu conține nicio adresă, cheie sau nume de model.

## Instalarea pe Windows (gazda)
Cerințe: Docker Desktop (WSL2), ~3 GB liberi, 8 GB RAM recomandat.

1. Descărcați modelul (2,0 GB, licență Apache-2.0):
   `docker compose run --rm dev bash scripts/model-download.sh`
   (sau manual, `qwen2.5-3b-instruct-q4_k_m.gguf` în `models/`; `models/` este ignorat de git).
2. Porniți serverul: `docker compose up -d llm` — imaginea oficială
   `ghcr.io/ggml-org/llama.cpp:server`, ascultă **doar pe 127.0.0.1:8080** pe gazdă și pe
   rețeaua internă `lab` (fără internet) pentru VM.
3. Verificare de pe gazdă: `curl http://127.0.0.1:8080/v1/models`.
4. Testele: `docker compose run --rm qemu` (AI-01…05, AGT-01…03 vorbesc cu modelul real).
5. Interactiv: `docker compose up -d vm novnc`, apoi http://localhost:6080/vnc.html și în
   consolă `ai`, `agent nou`.

Alternativă fără Docker: `llama-server.exe -m models\qwen2.5-3b-instruct-q4_k_m.gguf --host 127.0.0.1 --port 8080`
(binarul oficial llama.cpp pentru Windows); VM-ul din laborator îl atinge doar dacă
`scripts/fwd.py` este îndreptat spre gazdă — configurația implicită folosește containerul.
Nu publicați niciodată portul pe `0.0.0.0` al gazdei.

Performanță măsurată (CPU, 4 fire): 0,5–7 s pe răspuns scurt; o sarcină de 2 pași ≈ 25 s.

## Abstracția de calcul (v0.4, ADR-0015)
* API intern stabil: `AIRequest` → `AIResponse` (eticheta `INFER` a serviciului `ai`), fără
  legătură cu llama.cpp sau vLLM; `BACKENDS` raportează fiecare backend cu tipul (CPU / GPU /
  NPU), starea (disponibil / indisponibil / neimplementat) și dacă a fost verificat.
* Furnizori: `openai-compat-http` (orice server compatibil OpenAI — azi llama.cpp pe CPU, nodul
  `llm`) și `cpu-nativ` (nucleele int8 → i32, verificate la fiecare pornire în inelul 3; **fără
  model**). GPU/NPU: niciun furnizor; „GPU preferat” → CPU (marcat), „GPU obligatoriu” → refuz.
* De ce fără SIMD: programele din inelul 3 sunt compilate fără SSE, iar kernelul nu salvează
  starea FPU/SSE la comutare. Un model nativ cere întâi un ADR de kernel.
* Consolă: `ai` (cu tabelul backend-urilor), `noduri` (registrul și plasarea).

## Limitări (v0.4)
* Niciun model nu rulează nativ în DJENNER OS; inferența reală e pe nodul `llm` (CPU).
* Modelul de 3B greșește: inventează nume de servere dacă nu are faptele în context, scrie
  uneori în engleză („Bucharest”). Runtime-ul compensează parțial (fapte verificate, schemă,
  alternative), dar calitatea planificării ține de model.
* Fără streaming, un singur model servit.
* Modelul nu are acțiuni pe fișiere (intenționat); fișierele agentului le gestionează
  administratorul prin comenzile `/fisiere`, `/citeste`, `/scrie`, `/sterge`, `/partajeaza`.
* Sub-agentul DACP (`agent_lucrator`) nu este AI: execută un vocabular mic (`mandat`,
  `memorie`, `stare`).
