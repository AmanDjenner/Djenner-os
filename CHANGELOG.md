# Jurnalul schimbărilor

Doar ce a fost verificat apare ca „gata”. Detaliile testelor: docs/TESTING.md.

## v0.5.0 — în lucru (etape mici, fiecare verificată înainte de commit)
### Etapa A: jurnalul de securitate în kernel (ADR-0012 fundație, ADR-0016 §5)
* Revizuirea ADR-0012..0015 (`docs/architecture/ADR_REVIEW_v0.5.md`) și ADR-0016 (propus):
  planurile Control/Agent/Inferență/Securitate, gateway, registru, resurse.
* ABI: `secev` (înregistrare de 160 o, 30 de tipuri, severitate, sursă), `contain`,
  `registry`, `resource`; syscall-urile 0x84–0x89; dreptul `APPEND`; tipul `Containment`.
* `core/sec` (nou, testat pe host: 12 teste): lanțul SHA-256 cu geneză legată de pornirea
  anterioară și goluri declarate, verificarea de sigilii, regulile deterministe de detecție
  și registrul de incidente (folosite din etapa E).
* Kernel: `secjournal` — evenimente structurate la punctele de decizie (mandat, aprobări,
  delegare, cote, procese, syscall-uri necunoscute, capabilități refuzate, G1/G2, oprire de
  urgență), lanț calculat **de kernel**, limitarea rafalelor la 50/s per proces cu agregare,
  sigilii pe serial la 256 de înregistrări / 60 s / oprire; copia pe disc prin `stocare`
  (acceptată doar dacă continuă lanțul); firul `sec-paznic`; izolare reversibilă (carantină)
  doar pentru agenți. **G1 și G2 reparate; G5 redus** (vezi limitarea de mai jos).
* Consolă: `jurnal securitate [n]`, `verifica jurnal`, `sigiliu`, `carantina [PID]`,
  `elibereaza <PID>`.
* `scripts/djfs-sec.py`: verificator extern; PER-01 extins cu trunchiere și modificare.
* Limitare cunoscută: lanțul nu are cheie (HMAC); o copie de pe disc rescrisă integral e
  detectată doar comparând cu sigiliile de pe serial (propunerea P1 așteaptă aprobare).
### Etapa B: registrul agenților (ADR-0016 §3)
* Serviciul `registru` (inelul 3): identitatea, mandatul, starea, părintele, nodul, spațiul de
  stocare și consumul fiecărui agent; sursa adevărului e kernelul (expeditor 0). Agenții:
  doar `WHOAMI` și `DISCOVER` (fără consumul altora); orice scriere a lor e refuzată și
  raportată în jurnalul de securitate. DACP neschimbat.
* Kernel: planul de control (`control.rs`) — înregistrarea trimisă **înainte** de prima
  instrucțiune a agentului, părintele cunoscut la creare, stările (pauză, carantină, oprire),
  consumul la 1 s; `registru` căzut e repornit de kernel și reprimește agenții activi.
* Corecturi găsite de teste: capetele client ale serviciilor stau mereu în spațiul task-ului 0
  (repornirea dintr-un alt fir le punea în spațiul greșit); copia pe disc a jurnalului de
  securitate e trimisă de un singur fir odată, cu resincronizare după un răspuns pierdut.
* Consolă: `registru`.
### Etapa C: managerul de resurse (ADR-0016 §4)
* `djenner_compute::resources::Pool` (6 teste noi pe host): noduri cu roluri (agenți /
  inferență / control+stocare), CPU obligatoriu, GPU/NPU doar raportate, rezervări de agenți
  (RAM din mandat, 1 unitate CPU), tichete de inferență după încărcarea relativă, GPU
  preferat → CPU / obligatoriu → refuz, nod căzut scos din rutare și reîncercat.
* Serviciul `resurse` (inelul 3, domeniu protejat): admisia de la kernel, tichete doar
  pentru gateway, noduri adăugate/eliminate din consolă (doar de inferență în v0.5,
  neverificate). Nodul local: RAM liber măsurat după pornirea serviciilor, discul raportat
  de `stocare`, 1 nucleu; nicio accelerare presupusă.
* Kernel: admisia înainte de prima instrucțiune a agentului (refuz → pornire oprită, cu
  motivul exact, în jurnalul de securitate), eliberarea la încheiere; fără `resurse`, doar
  cotele mandatului (avertizare). Consolă: `noduri adauga`, `noduri elimina`; `noduri`
  arată și rezervările și încărcarea.
### Etapa D: gateway-ul AI (ADR-0016 §2)
* Serviciul `ai` devine gateway: cererile (`CHAT`, `INFER`, flux) sunt mașini de stări
  asincrone (tichet de la `resurse` → DNS → conexiune → trimitere → primire); un singur server
  de model servește mai mulți agenți simultan (16 cereri, 2 pe proces). Termen pe cerere
  (implicit 120 s; `gateway termen <s>`), o singură reîncercare pe alt nod doar dacă nu s-a
  primit nimic, nodul care nu răspunde raportat (`NODE_DOWN`) și readus după `ai model`.
* Flux SSE (`INFER_START` / `INFER_POLL`): textul citit pe bucăți, doar de procesul care l-a
  pornit. Evidența pe proces (cereri, erori, tokeni, timp) în `gateway` și în registru.
* Paza punctelor de inferență (`net::GUARD`): `retea` refuză conexiunile directe ale altor
  procese la model (`llm:8080`, `10.0.2.100:8080`, nodurile din `resurse`) și le raportează
  (`NetBlocked`). Agenții nu pot ocoli gateway-ul.
* Syscall nou `ChannelCallStart` (0x15): RPC asincron; canalul de răspuns îl creează tot
  kernelul (indicatorul `CALL` rămâne rezervat kernelului), apelantul primește capătul `RECV`.
* `retea`: gateway-ul are până la 16 conexiuni (ceilalți 8); un nod e raportat căzut doar
  pentru erori ale nodului, nu pentru limite locale.
* `resurse`: punctul configurat în `ai` e un nod („model-ai”), `NODE_UP`, refuzuri `ACQUIRE`
  cu cod. Programe de test `gw_infer`, `gw_bypass`; testele GW-01..05.
* Verificat: QEMU 87/87 (de două ori la rând), check.sh, IMG-01 (cd, disc-brut), PER-01.
* Limitări: paza acoperă doar punctele cunoscute de kernel; legătura gateway → nod nu e
  autentificată (v0.6); `STATUS`/`BACKENDS` rămân sincrone.
### Etapa E: serviciul `aparare` (ADR-0012 §3, §5, §8; ADR-0016 §5)
* Serviciul `aparare` (inelul 3, domeniul protejat „audit”): abonatul jurnalului de securitate;
  detectoarele deterministe și incidentele din `core/sec` (fără AI, fără rețea); fiecare
  incident deschis/escaladat e scris în jurnal (`Incident`) și anunțat la consolă, cu faptele,
  dovezile (numerele înregistrărilor) și recomandarea.
* Răspunsul automat e **dezactivat implicit** (doar recomandări). Activat de administrator,
  aplică automat **doar carantina** (reversibilă, prin `Containment`, verificată de kernel);
  oprirea unui mandat/proces rămâne decizia administratorului; nicio acțiune nu vine de la AI.
* Kernel (`aparare.rs`): supravegherea din `sec-paznic` — `aparare` căzut e repornit
  (`ServiceDown`/`ServiceRestarted` în jurnal), cel mult 5 ori în 60 s; politica e păstrată de
  kernel și retrimisă după repornire; cererile consolei au termen de 2 s. La repornire,
  incidentele se reconstruiesc din jurnalul din memorie, fără acțiuni și înregistrări repetate.
* Consolă: `aparare`, `aparare auto da|nu`, `aparare opreste|porneste`, `incidente`,
  `incident <ID> [inchide|fals]`.
* Simulatorul de atac `atac_sondare` (ATK-01; pornește doar sub mandat). Testele CDE-01,
  ATK-01, SEC-E01, SEC-E02.
* Eroare găsită de SEC-E02 și corectată: politica retrimisă din firul `sec-paznic` folosea
  spațiul de capabilități al firului curent, nu al task-ului 0.
* Verificat: vezi docs/TESTING.md (QEMU 91/91, check.sh, IMG-01, PER-01).
* Limitări: închiderile incidentelor nu supraviețuiesc repornirii `aparare` (incidentele nu sunt
  persistente); evenimentele ieșite din inelul de 4096 înainte de analiză sunt doar numărate;
  carantina nu expiră automat (proiectul cere 10 min, neimplementat); doar detectoarele cu
  surse de evenimente (D1, D2, D4, D5, D9–D12, D15); fără linii de bază și fără analiza AI.
  (Starea de la etapa E, păstrată; limitările marcate mai sus sunt tratate în etapa F.)
### Etapa F: finalizare și întărirea apărării cibernetice (P1–P4, modul fără model)
* **P2 — expirarea carantinei:** carantina automată expiră după 10 min (timp al kernelului,
  verificat de `sec-paznic`); `aparare` nu o reînnoiește pentru același incident; eliberarea
  verifică identitatea procesului (PID + momentul creării), deci un PID refolosit nu e eliberat
  greșit. Teste QUA-01..03.
* **P4 — evenimentele pierdute:** cursorul de analiză al `aparare` în inelul jurnalului;
  evenimentele ieșite din inel înainte de analiză sunt numărate și declarate printr-o
  înregistrare `AnalysisGap` (de la, până la, câte, câte critice); cele critice au prioritate
  (păstrate separat). Copia pe disc declară golurile cumulat, sub același lacăt, și verificatorul
  (`chain.rs`, `djfs-sec.py`) le acceptă doar declarate. La oprire, copia pe disc e adusă la zi
  (≤ 30 s). Teste LOSS-01 (926 pierdute = 926 numărate; oprirea de urgență 5–7 ms sub
  rafală), LOSS-02.
* **P1 — incidente persistente:** registrul `serviciu/aparare/incidente` (înregistrări de 160 o,
  lanț SHA-256: deschis / confirmat / fals pozitiv, cu rezumatul dovezilor); `aparare` îl
  încarcă la pornire, păstrează închiderile după repornirea serviciului și a sistemului,
  arată incidentele pornirilor anterioare (`P<pornire>-<cheie>`); coada ruptă e tăiată,
  coruperea → copie `incidente.corupt.<pornire>.<ms>` și incident „ridicat”; compactare la 2048
  înregistrări. Spațiul `serviciu/aparare` e legat de PID-ul serviciului de kernel (nu de
  agenți). Simulatorul `atac_incidente`. Teste INC-01..04; PER-01 verifică a doua pornire.
* **P3 — detecție extinsă și izolare de rețea:**
  * `core/sec/profile`: D16 (abatere de la profil: operații, cereri AI) și D17 (conexiuni
    neobișnuite: ritm, destinații noi); profil pe tip de agent și pe proces, învățat doar din
    ferestrele normale; abaterea cerută pe ferestre consecutive (mai puține alarme false);
    praguri configurabile (`aparare prag …`), reținute de kernel. Regulile cu prag fix rămân;
    AI nu este detector.
  * Kernel (`guard`): izolarea de rețea per proces — cererile IPC ale agentului către
    serviciile „rețea locală” (`retea`, `ai`) refuzate (`NetBlocked`), conexiunile deschise
    închise de `retea` (`DROP_OWNER`, doar kernelul); procesul continuă să ruleze; termen
    implicit 10 min, eliberare din consolă, identitate verificată; serviciile, `aparare` și
    firele kernelului (consola) nu pot fi izolate. Cu răspunsul automat activ, D17 → izolare.
  * Limitele aplicate de kernel (doar din consolă): procesor (buget de tick-uri pe 200 ms, în
    planificator), memorie (cota coborâtă), procese copil, conexiuni noi/min, cereri AI/min;
    depășirile refuzate și scrise în jurnal (`QuotaHit`). Evenimente noi: `NetConnect`,
    `AiRequest`.
  * Simulator `agent_retea` (doar ecoul 10.0.2.101 din laboratorul VM). Teste NISO-01,
    LIM-01, BEH-01.
* **Modul fără model:** `ai dezactiveaza|activeaza`; gateway-ul refuză explicit cererile
  („AI dezactivat de administrator … niciun răspuns simulat”) și nu mai contactează modelul;
  detecția și răspunsul nu depind de el. Model indisponibil → eroare clară (AI-04, AI-05).
  Test NOAI-01.
* Corecturi găsite de teste: golurile copiei pe disc între loturi (PER-01); `aparare` fără
  memorie după reluarea unui flux mare (citire în flux); numărul pornirii citit înainte de
  inițializarea jurnalului; precondiția GW-05 (cerere prea scurtă) — aserțiunile neschimbate.
* Limitări: izolarea de rețea acoperă drumul prin serviciile `retea`/`ai` (singurul drum spre
  rețea în DJENNER); limita de procesor are granularitatea unui tick (10 ms); D16 nu are un
  test QEMU separat (doar pe host); profilurile nu sunt persistente; lanțul jurnalului nu are
  cheie (HMAC); fără IOMMU; netestat pe hardware real.

## v0.4.0 — 2026-12-13 (verificat în QEMU: 69 de teste T3, PER-01, IMG-01)
### Etapa A: stocare persistentă (ADR-0013, ADR-0014)
* `MASTER_ARCHITECTURE.md` și `docs/architecture/HYBRID_AI_CLOUD.md` (lipseau; propuse).
* `core/store`: DJFS — blocuri de 4 KiB, CRC-32 pe fiecare bloc / inod / superbloc, copiere
  la scriere, spații de nume, fișiere doar-adăugare, partajare de citire; lanțul SHA-256 al
  jurnalului (format generic, compatibil cu viitorul `secjournal`).
* Serviciul `stocare` (inel 3): driver virtio-blk (interogare), DJFS, jurnal persistent cu
  rotație și carantină (`jurnal.rupt`) la lanț rupt. Formatează doar un disc gol.
* Kernel: detecție virtio-blk, legarea PID → `agent/<mandat>` (expeditor 0), firul
  `jurnal-disc` (loturi, goluri marcate), comenzi `stocare`, `fisiere`, `jurnal disc`,
  `verifica stocare`; testele așteaptă montarea discului.
* `agent_ai`: memoria (episoade, fapte, conversație, raport) salvată pe disc și recuperată la
  repornire; episoadele vechi intră în instrucțiuni ca „experiență”, separat de acțiunile
  sesiunii; comenzi de administrator `/fisiere`, `/citeste`, `/scrie`, `/sterge`,
  `/partajeaza`, `/retrage`, `/citeste_partajat`. **Nu e antrenare neuronală.**
* Securitate: G1 (linii falsificabile în jurnal) reparat; G2 parțial (subsistemul forțat);
  G5 parțial (jurnal persistent cu lanț, dar protejat de un serviciu din inelul 3).
### Etapa B: abstracția de calcul AI și cloudul hibrid (ADR-0015)
* ABI `compute`: `BackendInfo` (ComputeBackend), `AIRequest`, `AIResponse`, etichetele
  `INFER` și `BACKENDS`; ABI `cluster`: `NodeDescriptor`, `AgentPlacement`, regulile de plasare.
* `core/compute`: trăsătura `InferenceProvider`, `Router` (doar backend-uri disponibile și
  verificate; GPU preferat → CPU; GPU obligatoriu → refuz), nucleele CPU întregi (int8 → i32)
  cu autotest, `ResourceManager` (noduri, descoperire, plasare, eliminare cu replasare).
* `ai`: `INFER` independent de motor (furnizorul `openai-compat-http`), `BACKENDS` cu starea
  reală; autotestul nucleelor rulat în inelul 3 la pornire (133 Mop/s, scalar, în QEMU/TCG).
* Consolă: `ai` afișează backend-urile; `noduri` afișează registrul și plasarea.
### Limitări (neimplementate în v0.4)
* Niciun model nu rulează nativ în DJENNER OS: lipsesc SIMD (kernelul nu salvează starea
  FPU/SSE — cere un ADR de kernel) și încărcarea unui model GGUF de pe disc.
* GPU și NPU: doar interfața și raportarea „neimplementat”; niciun driver.
* Cloudul hibrid: doar registrul local; niciun protocol între noduri DJENNER.
* Benchmark-urile comparative (Windows / Linux / DJENNER) nu au fost măsurate.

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
