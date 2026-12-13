# Jurnalul schimbărilor

Doar ce a fost verificat apare ca „gata”. Detaliile testelor: docs/TESTING.md.

## v0.3.0 — 2026-12-13 (verificat în QEMU, cu modelul real)
### Etapa C: DACP între agenți
* `agent_lucrator`: sub-agent DACP (nu AI) sub sub-mandat delegat; descoperire, sarcini,
  rezultate, colaborare, refuzul delegării mai departe; acceptă doar agentul părinte.
* `agent_ai`: acțiunea `delega` (înlocuiește `subagent`): sub-mandat mai restrâns, verificarea
  identității (PID de la kernel) și a sub-mandatului raportat, sub-sarcini prin DACP.
* ABI: `dacp::encode`, `dacp::decode`, `dacp::field` (+1 test ABI, 44).
* Teste: DACP-01, DACP-02, AGT-04 (60 de teste T3).
* Testele cu agenți citesc doar jurnalul apărut după pornirea agentului.

### Corectat
* MEM-03 măsura heap-ul kernelului cu preempțiune activă: serviciile `retea`/`ai`, pornite
  în paralel, alocau între cele două citiri (eșec intermitent observat o dată la IMG-01).
* `agent_lucrator` acceptă și formulări libere ale sarcinii de memorie („256 KiB de memorie”).
* `agent_ai` semnalează („ATENȚIE (verificare runtime)”) textul modelului care pretinde acțiuni
  neexecutate — observat în VM: modelul imita formatul istoricului.

### Neimplementat
* Streaming al răspunsurilor; persistența memoriei; colaborare între agenți AI egali.

## v0.3 — etapa B: comunicare AI cu model real (verificat în QEMU)
### Adăugat
* Serviciul `ai` în inelul 3 (ADR-0011): client HTTP peste `retea` spre llama.cpp
  (`llm:8080`, compatibil OpenAI); conversații separate pe (PID, număr); context limitat;
  pas JSON impus de schemă (`response_format`); erori în română; `CONFIG` doar de la kernel.
* Runtime-ul de agent `agent_ai` (sub mandat): planificator ReAct cu vocabular închis,
  motor de execuție prin syscall/IPC verificate de kernel, memorie episodică și semantică,
  reîncercare/alternative, raport care separă acțiunile executate de textul modelului.
* ABI: `djenner_abi::ai`, `djenner_abi::learn`, `djenner_abi::dacp` (formatul DACP v1).
* Consola: `agent nou` (model → mandat → sarcină), `agenti`, `vorbeste`, `istoric`,
  `conversatie`, `inchide conversatie`, `ai`, `ai model <gazdă> <port>`.
* Teste cu modelul real: AI-01…AI-05, AGT-01…AGT-03 (57 de teste T3, ABI 43).
* Docs: AI_RUNTIME.md (inclusiv instalarea llama.cpp pe Windows), AGENT_COMMUNICATION.md,
  SECURITY_MODEL.md; termenul testelor QEMU: 400 s.

## v0.3 (în lucru) — etapa A: rețea (verificat în QEMU)
### Adăugat
* Kernel: enumerare PCI, BAR-uri, MSI-X, firul „livrare-irq”; capabilitatea `Device`;
  syscall-urile `DeviceInfo`, `DeviceConfigRead`, `DeviceMap`, `DmaAlloc` (ADR-0010).
* Serviciul `retea` în inelul 3: driver virtio-net și stiva smoltcp (Ethernet, ARP, IPv4,
  ICMP, UDP, TCP, DHCP, DNS); protocolul IPC `djenner_abi::net`.
* `ChannelRecv` cu termen (`recv_flags::TIMEOUT`); heap opțional în `djenner_rt`.
* Consola: `retea`, `interfete`, `ip`, `ping`, `dns`, `conexiuni`.
* Laborator izolat: rețeaua Docker internă `lab`; `novnc` separat; serviciul `llm`
  (llama.cpp, modelul local Qwen2.5-3B-Instruct, `scripts/model-download.sh`).
* Teste NET-01…NET-07; 2 teste ABI noi.

### Corectat
* MEM-01 măsura contorul global de cadre cu preempțiune activă.

## v0.2.2 — 2026-12-12 (verificat în QEMU)
### Adăugat
* `spune <PID> <mesaj>`: conversație între consolă și un agent, pe un canal separat creat de
  kernel la `porneste … --mandat` (doar `RECV` pentru agent). Mesajele apar în jurnal.
  `agent_demo` răspunde **programat** (fără AI), cu eticheta `[programat]`.
* `ChannelRecv` acceptă `recv_flags::NONBLOCK`; `djenner_rt::try_recv` și `chat_poll`.
* Kernel: `ipc::call_timeout` (consola nu rămâne blocată de un agent care nu răspunde).
* Teste: CHAT-01, IPC-04; un test ABI nou (42 de teste T3, ABI 38).

### Corectat
* IPC: un capăt rămas fără partener putea marca închis un canal nou care îi refolosea locul
  în tabel. Era cauza unui eșec intermitent al SVC-01 (reprodus de IPC-04 înainte de corecție).
* Consola: promptul nu mai e desenat de două ori după un anunț apărut în timpul unei comenzi.

## v0.2.1 — 2026-12-12 (verificat în QEMU)
### Adăugat
* Consola: `porneste <program> [--mandat <ID>]`, `proces <PID>`, `opreste proces`, `pauza/reia proces`,
  `mandat nou` (asistent interactiv), `mandat <ID>`, `domenii`, `urmareste <ID>`, `cereri`,
  `aproba`, `respinge`, `jurnal [n]`; ajutorul pe secțiuni (docs/CONSOLE.md).
* Flux real de aprobare în regim standard: agentul așteaptă în kernel decizia administratorului.
* Syscall `ProcessTerminate` (0x41), acțiune ireversibilă reală. `MandateQuery` raportează
  permisiunea de delegare.
* Capabilitățile proceselor generate din mandat. Politica de lansare: agenții doar sub mandat,
  serviciile și programele interne niciodată din consolă.
* Paznicul mandatelor (oprire la expirare chiar fără syscall-uri); timpul unui mandat oprit
  rămâne înghețat.
* Somn real în scheduler (`sleep_until`), folosit de `Sleep`, așteptarea aprobărilor și consolă.
* Jurnal circular (256 de linii) și ecran liniștit în consola interactivă; anunțurile
  redesenează promptul.
* Programe: `agent_demo`, `agent_ajutor`, `agent_standard`, `agent_autonom`, `agent_ostil`.
* 12 teste T3 noi (40 în total), 1 test ABI nou, ADR-0009, docs/CONSOLE.md, capturi de ecran.

### Corectat
* Memoria unui proces terminat se întoarce acum în limita mandatului.
* Versiunea afișată pe ecran: 0.2.1 (era 0.1.0).

## v0.2 — 2026-12-12 (verificat în QEMU)
### Adăugat
* **Inelul 3:** intrare `syscall` (MSR), ieșire `iretq`, SMEP și SMAP, stivă de kernel per proces (TSS.RSP0).
* **Procese:** spațiu de adrese per proces, încărcător ELF (respinge W+X), stivă cu pagină de gardă,
  memorie anonimă cu cotă, creare prin syscall cu capabilitatea „fabrică”. O excepție din inelul 3
  oprește doar procesul, cu motivul în română.
* **ABI v0.2** (docs/kernel/SYSCALLS.md): `ProcessCreate`, `HandleRevoke`, `ServiceConnect`,
  `SystemInfo`, `MandateQuery`. Toate cele 19 apeluri validează argumentele, pointerii și drepturile.
* **IPC:** capabilități mutate atomic în mesaje, `ChannelCall` (RPC) cu canal de răspuns de unică
  folosință, eliberarea capabilităților din mesajele neprimite la distrugerea canalului.
* **Capabilități:** identificatori, arbore de derivare, revocare între procese, etichetă de mandat.
* **Mandate în kernel:** domeniu, acțiuni, durată (oprire automată la expirare), memorie, procese,
  delegare doar descrescătoare; jurnal cu explicații în română.
* **Oprire de urgență** din consolă: `pauza`, `reia`, `opreste`. `rollback` răspunde explicit că
  este indisponibil.
* **Servicii în spațiul utilizator:** `log` și `monitor` sunt procese. Biblioteca `djenner-rt`
  pentru programe.
* Consolă: `procese`, `programe`, `mandate`; `taskuri` arată inelul și starea de suspendare.
* 13 teste T3 noi (28 în total). `check.sh`/`check.ps1` verifică și workspace-ul `user/`.
* Documentație: SYSCALLS.md, USERSPACE.md, ADR-0008, acest fișier.

### Schimbat
* Serviciile `log`/`monitor` nu mai sunt fire ale kernelului; interfața lor IPC a rămas aceeași.
* Scheduler: task inactiv dedicat, suspendare, comutarea CR3 la schimbarea procesului.

### Încă lipsește (cunoscut)
* ROLLBACK (nu există instantanee); fluxul de aprobare `AskHuman` (rezolvat în v0.2.1).
* Repornirea automată a serviciilor căzute.
* `HandleRevoke` nu atinge capabilitățile aflate în mesaje încă neprimite.
* IPC neblocant (`WouldBlock`), cote CPU, SMP, sistem de fișiere (programele sunt incluse în kernel).
* Niciun model AI nu rulează încă în DJENNER (runtime-ul AI: v0.4).

## v0.1 — 2026-12-12 (verificat în QEMU)
Bootloader UEFI, kernel cu GDT/IDT/TSS, memorie (cadre, pagini, heap), APIC, scheduler preemptiv,
IPC cu capabilități, servicii `log`/`monitor` ca fire ale kernelului, imagine ISO, dashboard web,
consolă de administrare în română, interfața mandatelor (`core/abi/src/mandate.rs`).
