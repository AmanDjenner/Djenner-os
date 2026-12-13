# Strategia de testare

| Nivel | Unde rulează | Comandă | Ce acoperă |
|---|---|---|---|
| T1 — unitare pe host | Windows / Docker / CI | `cargo test --workspace` | Logică pură: `core/abi`, alocatoare, parsere |
| T2 — compilare cross | Windows / Docker / CI | `cargo build -p djenner-abi --target x86_64-unknown-none` | Codul comun nu depinde de `std` |
| T3 — integrare în QEMU | Docker (QEMU + OVMF) | `scripts/qemu-run.sh --test` | Boot, CPU, memorie, întreruperi, scheduler, IPC |
| T4 — calitate | toate | `cargo fmt --check`, `cargo clippy -D warnings` | Stil, avertismente |

`scripts/check.ps1` și `scripts/check.sh` rulează T1, T2 și T4 (inclusiv fmt/clippy/build pentru programele din `user/`).

La v0.4 (stocare persistentă + abstracția de calcul): **69 de teste T3** trec la fiecare pornire în QEMU (`docker compose run --rm qemu`), IMG-01 le rulează și din ISO (CD și disc brut, fiecare cu discul lui de date), iar PER-01 (`scripts/persist-test.sh`) le rulează de două ori pe același disc. Pe host: ABI 51/51, `djenner-store` 13/13, `djenner-compute` 9/9.

La v0.5 (în lucru): pe host ABI 60, `djenner-sec` 12, `djenner-compute` 15 (`Pool`: admisie după RAM/CPU, încărcare relativă, GPU preferat → CPU, GPU obligatoriu → refuz, nod căzut și recuperat, noduri adăugate/eliminate). Observație: într-o rulare IMG-01 [cd], INT-01 a măsurat 34 de tick-uri în 500 ms (emulare TCG sub încărcarea host-ului); două rulări repetate imediat au trecut (50 de tick-uri). Testul nu a fost relaxat. La etapa D, INT-01 a eșuat încă o dată, într-o rulare QEMU completă făcută când host-ul avea ~1–2 GiB RAM liber; următoarele patru rulări (QEMU ×2, IMG-01 cd și disc-brut, PER-01 cu două porniri) au trecut. Testul nu a fost relaxat. Etapa D: QEMU 87/87. Etapa E: QEMU 91/91 (de trei ori la rând cu codul final), IMG-01 cd și disc-brut, PER-01.

Etapa F (P1–P4, modul fără model): pe host ABI 60, `djenner-sec` 22 (cu registrul incidentelor și profilurile), `djenner-compute` 15, `djenner-store` 13, `djenner-mm` 9, `djenner-elf` 5. QEMU 104 teste. Rezultatele rulărilor de release sunt în secțiunea „Release v0.5.0” de mai jos.

### Testele noi din v0.5 (QEMU)
| ID | Ce verifică | Stare |
|---|---|---|
| SEC-01..07 | Jurnalul de securitate: lanț, sigilii, rafale agregate, copie pe disc, `Containment` | **trec** |
| REG-01..03, RES-01..03 | Registrul agenților, managerul de resurse | **trec** |
| GW-01..05 | Gateway AI: agenți simultani, flux, ocolire refuzată, termen | **trec** (model real) |
| CDE-01, ATK-01, SEC-E01, SEC-E02 | `aparare`: detecție, simulator de atac, repornire, politica | **trec** |
| INC-01..04 | Incidente persistente, închideri păstrate, corupere, atacuri asupra registrului | **trec** (INC-02 doar la a doua pornire, PER-01) |
| QUA-01..03 | Expirarea carantinei, nereînnoire, identitate | **trec** |
| LOSS-01, LOSS-02 | Evenimente pierdute numărate și declarate, oprirea de urgență sub rafală | **trec** |
| NISO-01 | Izolarea de rețea per proces (kernel), ținte protejate, termen, eliberare | **trec** |
| LIM-01 | Limitele de procesor, memorie, procese, conexiuni/min, cereri AI/min | **trec** |
| BEH-01 | Profil învățat, fără alarme false pentru comportamentul normal, rafală → D17 + izolare automată | **trec** |
| NOAI-01 | Modul fără model: refuz explicit, detecție fără AI, răspuns real după reactivare | **trec** |

## Testele în QEMU (T3)
* Kernelul compilat cu feature-ul `qemu-test` rulează testele interne și scrie pe portul de
  I/O `0xF4` (dispozitivul `isa-debug-exit`): `0x10` = succes, `0x11` = eșec.
* QEMU iese cu codul `(valoare << 1) | 1`: **33 = succes**, **35 = eșec**. Orice alt cod
  (inclusiv timeout-ul de 60 s) înseamnă eșec.
* Ieșirea serială se salvează în `target/qemu-serial.log` pentru diagnostic.
* Opțiunea `-no-reboot` transformă un triple fault în ieșire, nu în buclă.

## Teste inițiale definite

| ID | Componentă | Test | Nivel | Stare |
|---|---|---|---|---|
| ABI-01…27 | `core/abi` | Round-trip-uri, limite, invarianți, layout stabil, numerele syscall-urilor (inclusiv `ProcessTerminate`), `SystemStats`, cuvintele-cheie ale domeniilor | T1 | **trec** (cu MND, CHAT, dispozitive, rețea, AI, DACP, stocare, memorie persistentă, calcul, cluster: 51/51) |
| STORE-H | `core/store` | DJFS: scriere/citire/remontare, suprascriere și ștergere (blocuri eliberate), doar-adăugare, nume invalide și traversare, separarea spațiilor, partajare/retragere, corupție (bloc, inod, superbloc) detectată, disc străin neformatat, spațiu epuizat fără scurgeri, **cădere de curent la fiecare punct al unei rescrieri → versiunea veche sau nouă**, fișier de 2 MiB; lanțul SHA-256: orice octet modificat, ștergere, inversare, trunchiere | T1 | **trec** (13/13) |
| COMPUTE-H | `core/compute` | Router: GPU neverificat nu e folosit, GPU obligatoriu refuzat, GPU preferat → CPU marcat, furnizor eșuat → următorul, local înaintea celor la distanță; nucleele int8 față de o referință i64 (inclusiv cazul extrem al acumulatorului), recuantizare, autotest fixat și recalculat independent; ResourceManager: noduri invalide refuzate, server GPU partajat adăugat/eliminat, replasare, agenți doar locali | T1 | **trec** (9/9) |
| MND-01…10 | `core/abi::mandate` | Mod Standard/Autonom: execuție în mandat, refuz în afara lui, domenii protejate, limite (inclusiv memorie și procese), oprire de urgență, delegare doar descrescătoare, forma binară | T1 | **trec (10/10)** |
| ELF-01…05 | `core/elf` | Validarea executabilelor ELF64 (semnătură, arhitectură, limite segmente) | T1 | **trec (5/5)** |
| ABI-NS | `core/abi` | Compilare `x86_64-unknown-none` și `x86_64-unknown-uefi` | T2 | **trece** |
| ENV-01 | mediu | QEMU + OVMF în container pornesc firmware-ul UEFI | manual | **trece** |
| BOOT-00 | boot | Bootloaderul pornește în QEMU, harta memoriei UEFI → `MemoryRegion` validă, ieșire cu 33 (`scripts/qemu-screenshot.sh`) | T3 | **trece** |
| BOOT-01 | boot | Kernelul primește un `BootInfo` valid și harta memoriei conține imaginea kernelului | T3 | **trece** |
| CPU-01 | cpu | `int3` → handler → revenire | T3 | **trece** |
| CPU-02 | cpu | #DF, NMI și #MC configurate pe stive IST separate (TSS + IDT) | T3 | **trece** |
| CPU-02b | cpu | Depășirea stivei (pagină de gardă) → `#DF` pe IST, fără triple fault | T3 | **trece** |
| CPU-03 | cpu | #PF prins, CR2 corect, execuție reluată | T3 | **trece** |
| MM-01…09 | `core/mm` | Bitmap de cadre și heap first-fit (inclusiv 20 000 de operații aleatoare cu verificarea datelor) | T1 | **trec (9/9)** |
| MEM-01 | mm | 10 000 alocări/eliberări de cadre, distincte, contor final egal | T3 | **trece** |
| MEM-02 | mm | Map/unmap + scriere/citire prin noua mapare, #PF după demapare | T3 | **trece** |
| MEM-03 | mm | `Box`/`Vec`/`String` pe heap-ul kernelului, fără scurgeri (măsurat fără preempțiune, din v0.3.0) | T3 | **trece** |
| INT-01 | int | Timerul APIC la 100 Hz: 45–55 tick-uri în 500 ms (măsurate cu TSC) | T3 | **trece** |
| SCH-01 | sched | 3 task-uri fără cedare progresează în fiecare din 3 ferestre de 100 ms; se termină curat | T3 | **trece** |
| IPC-01 | ipc | 10 000 de drumuri ping-pong între 2 task-uri, conținut și expeditor verificate; debit raportat | T3 | **trece** |
| NET-01 | rețea | Placa virtio-net detectată pe PCI (BAR-uri, MSI-X), serviciul `retea` rulează în inelul 3 și raportează MAC-ul | T3 | **trece** |
| NET-02 | rețea | Ethernet + DHCP: adresă validă, cadre trimise și primite, întreruperi MSI-X livrate ca mesaje IPC | T3 | **trece** |
| NET-03 | rețea | ARP + IPv4 + ICMP: ping către 10.0.2.2 primește răspuns | T3 | **trece** |
| NET-04 | rețea | TCP: conexiune la ecoul laboratorului, 3000 de octeți trimiși și primiți identic, închidere | T3 | **trece** |
| NET-05 | rețea (negativ) | Socket inexistent/străin, 5 cereri invalide, port închis, ping spre internet → refuzate | T3 | **trece** |
| NET-06 | rețea | UDP: răspunsul DNS corespunde interogării (id, bit de răspuns); numele de internet nu se rezolvă (izolare) | T3 | **trece** |
| NET-07 | rețea | DNS: `llm` (serverul de model al laboratorului) se rezolvă la IPv4 | T3 | **trece** (cere `docker compose up -d llm`) |
| AI-01 | ai | Serviciul `ai` în inelul 3 ajunge la modelul real (`GET /v1/models`) | T3 | **trece** (model real) |
| AI-02 | ai | Conversație în română cu modelul real: răspuns corect (capitala) și context păstrat | T3 | **trece** (model real) |
| AI-03 | ai | Pas JSON impus de schemă: acțiunea aleasă de model aparține vocabularului închis | T3 | **trece** (model real) |
| AI-04 | ai (negativ) | Conversație străină/inexistentă refuzată; cereri invalide refuzate; model deconectat (port greșit) → eroare în română, apoi revenire | T3 | **trece** |
| AI-05 | ai (negativ) | Pierderea rețelei spre model (gazdă care nu răspunde): eroare după ~5 s, fără blocaj; revenire după restabilire | T3 | **trece** |
| AGT-01 | agent AI | `agent nou` (autonom, lucru+rețea) → modelul alege `ping llm` → kernelul verifică → executată → raport; `vorbeste` primește răspunsul modelului | T3 | **trece** (model real) |
| AGT-02 | agent AI (negativ) | Mandat fără „rețea”: kernelul refuză conectarea la `ai`; agentul raportează blocajul | T3 | **trece** |
| AGT-03 | agent AI | Oprire de urgență în timpul unei cereri către model: agentul oprit, serviciul `ai` funcțional | T3 | **trece** (model real) |
| DACP-01 | DACP | Descoperire: expeditorul (pus de kernel) = sub-agentul pornit; mandatul raportat = sub-mandatul dat de kernel | T3 | **trece** |
| DACP-02 | DACP (negativ) | Sarcini executate prin kernel; acțiune necunoscută, `Delegate`, colaborare în afara competențelor, alocare peste sub-mandat, versiune invalidă → refuzate; delegare mai largă decât mandatul → refuzată de kernel | T3 | **trece** |
| AGT-04 | agent AI + DACP | Modelul alege `delega`; `agent_ai` pornește `agent_lucrator` sub sub-mandat, îl verifică, sub-sarcina e executată, rezultatul intră în raport | T3 | **trece** (model real) |
| MEM-01 (rev.) | memorie | Măsurătoarea globală a cadrelor rulează fără preempțiune (serviciul `retea` lucrează în paralel) | T3 | **trece** |
| IPC-04 | ipc | Regresie: după eliberarea unui capăt, capătul rămas nu mai închide canalul nou care îi refolosește locul în tabel (8 runde; eșua înainte de corecție, cauza unui eșec intermitent al SVC-01) | T3 | **trece** |
| CHAT-01 | consolă | `spune <PID>`: răspuns programat de la agentul întrebat, al doilea agent pe canalul lui, conversația în jurnal; sub-agent fără canal, argumente greșite, PID inexistent, agent suspendat → refuz; după reluare răspunde; oprirea mandatului închide conversația | T3 | **trece** |
| IPC-02 | ipc + cap | Fără `SEND` → `PermissionDenied`; `derive` nu crește drepturile; transfer fără `GRANT` refuzat; handle invalid; canal închis | T3 | **trece** |
| STO-01 | stocare | Disc virtio-blk detectat pe PCI, `stocare` în inelul 3, DJFS montat (formatat doar fiindcă discul era gol), lanțul jurnalului verificat la montare | T3 | **trece** |
| STO-02 | stocare | Fișier de 10 000 o scris în bucăți și citit identic, suprascriere, ștergere; nume invalide (`../`, `//`, absolut, majuscule) refuzate; jurnalul persistent nu poate fi rescris sau șters | T3 | **trece** |
| STO-03 | stocare (izolare) | Doi agenți `agent_ai` (spațiile `agent/sto-a`, `agent/sto-b`): fișiere separate, citire fără partajare refuzată, traversare refuzată, partajare de citire și retragere, refuzurile și citirile partajate în jurnal | T3 | **trece** |
| STO-04 | stocare (negativ) + G1 | `stoc_test`: BIND/JOURNAL/VERIFY/JOURNAL_TAIL/LIST_NS refuzate unui proces, LIST fără spațiu legat de kernel refuzat; fără domeniul „lucru” conectarea e refuzată de kernel; un text cu `\n` rămâne o singură linie (G1) | T3 | **trece** |
| STO-05 | persistență | Contorul de porniri; datele pornirii anterioare recuperate; memoria agentului (aceeași identitate) recuperată; un bloc corupt e refuzat la citire și semnalat de verificare | T3 | **trece** (complet doar în PER-01) |
| STO-06 | jurnal persistent | O linie a kernelului ajunge pe disc; verificarea completă: sume de control fără corupție, lanț SHA-256 valid | T3 | **trece** |
| PER-01 | persistență după repornire | `scripts/persist-test.sh`: două porniri complete pe același disc; între ele un bloc modificat brut și o înregistrare a jurnalului modificată **cu CRC-urile recalculate**; a doua pornire: date și memorie recuperate (inclusiv episoadele agenților AI), corupția brută refuzată, lanțul rupt detectat la înregistrarea exactă, segmentul pus în carantină, jurnal nou verificat | T3 | **trece** |
| PER-01 (v0.5) | jurnal de securitate | Același PER-01, extins: `scripts/djfs-sec.py` (verificator extern, reimplementare independentă a regulii lanțului) verifică copia de pe disc și sigiliile de pe serial; **trunchierea** copiei (consistentă pentru DJFS și pentru lanț) e detectată doar de sigiliul final „oprire”; o înregistrare de la mijloc modificată **cu CRC-urile recalculate** e detectată la montare, segmentul pus în carantină (`securitate.rupt`), kernelul înregistrează constatarea, lanțul nou se verifică extern; copia pe disc nu se oprește în nicio pornire | T3 | **trece** |
| SEC-01 | jurnal de securitate | Înregistrări structurate de 160 o; prima e „pornire” cu numărul pornirii de la `stocare`; lanțul din memorie verificat; sigiliul scris pe serial și înregistrat ca „sigiliu” | T3 | **trece** |
| SEC-02 | magistrala de evenimente | `agent_ostil` și `badsys`: proces pornit/încheiat, refuzuri, syscall-uri necunoscute — cu PID și mandat puse de kernel, sursa „kernel”. Din etapa E (eșec găsit la IMG-01 [cd]: `aparare` a scris în aceeași fereastră incidentul despre `agent_ostil`): fiecare eveniment de tip rezervat kernelului are în continuare sursa „kernel”; sunt acceptate doar constatări ale unui serviciu de sistem, de tipurile care se pot adăuga, niciodată ale proceselor testate | T3 | **trece** |
| SEC-03 | falsificare (G1, G2) | `sec_test` sub mandat: linie cu `\n` care imită un sigiliu (neutralizată), nivel „Eroare” coborât la „Avertizare”, `SecRead`/`SecAppend`/`SecCheckpoint`/`Contain` cu handle-uri inventate și syscall 0x8A refuzate; toate apar în jurnalul de securitate | T3 | **trece** |
| SEC-04 | jurnalul de audit (negativ) | Mandatele nu generează capabilități `AuditLog`/`Containment`/`Device`; chiar cu o capabilitate `AuditLog` strecurată artificial, kernelul refuză orice operație pe jurnal unui proces cu mandat | T3 | **trece** |
| SEC-05 | integritate | Lanțul din memorie se verifică de la geneză (legată de capătul copiei de pe disc); 3 modificări de un octet detectate; copia de pe disc verificată de `stocare` | T3 | **trece** |
| SEC-06 | inundare | 2000 de apeluri refuzate în ~20 ms: 50 de evenimente individuale + 1950 agregate („inundare”, risc ridicat), niciunul pierdut fără numărare; kernelul rămâne disponibil | T3 | **trece** |
| SEC-07 | izolare reversibilă | Carantina oprește agentul, reluarea mandatului nu-l scoate din carantină, eliberarea îl reia; serviciu de sistem / fir al kernelului / PID inexistent refuzate; oprirea de urgență funcționează peste carantină; acțiunile apar în jurnal | T3 | **trece** |
| CDE-01 | aparare (detecție) | `atac_sondare` sub mandat (25 de handle-uri inventate, la 20 ms) → incident „ridicat”, D1, cu 20 de dovezi care sunt exact refuzurile kernelului pentru acel proces; `Incident` în jurnal cu autorul `aparare` pus de kernel; fără răspuns automat procesul continuă (doar recomandare); `aparare` e în domeniul protejat „audit”; închiderea de către administrator | T3 | **trece** |
| ATK-01 | aparare (răspuns) | Răspuns automat activat: `atac_sondare` pus în carantină de `aparare` (acțiunea în jurnal cu autorul `aparare`) în < 2 s de la primul refuz (măsurat în 5 rulări: 501–648 ms; de la atingerea pragului: 37–119 ms); procesul nu mai primește procesor; oprirea de urgență funcționează peste carantină | T3 | **trece** |
| SEC-E01 | independența opririi de urgență | `aparare` nu poate fi pus în carantină; oprit de administrator → nu e repornit, consola nu așteaptă (0 ms), carantina/eliberarea din consolă și oprirea de urgență funcționează (5–9 ms); pornit din nou → starea reconstruită; în timpul unei inundări de 2000 de evenimente oprirea de urgență durează 15–16 ms, iar `aparare` răspunde după aceea | T3 | **trece** |
| SEC-E02 | căderea monitorizării | `aparare` oprit forțat (simulare de cădere) → `ServiceDown` + `ServiceRestarted` în jurnal, repornit în 66–147 ms, politica retrimisă, incidentul din CDE-01 reconstruit (`[reconstruit]`) fără nicio acțiune sau înregistrare repetată, agentul sub mandat continuă; căderi repetate → kernelul renunță după 5 reporniri în 60 s; oprirea de urgență funcționează fără `aparare`; pornirea din consolă | T3 | **trece** |
| REG-01 | registrul agenților | `reg_test` sub mandat: `WHOAMI` întoarce identitatea pusă de kernel (PID, mandat, program, spațiu de stocare); `DISCOVER` fără consumul altora; 9 scrieri/citiri neautorizate (înregistrare falsă, stare, oprirea altui agent, consum, gateway fals, `REGISTER`, `LIST`, `GET`) refuzate, în jurnal și în jurnalul de securitate cu autorul pus de kernel; identitatea neschimbată; sub-agent cu mandat delegat: părintele și mandatul părinte corecte; oprirea ajunge în registru | T3 | **trece** |
| REG-02 | registrul agenților | Consumul (memorie, cuante de procesor) măsurat de kernel ajunge în registru; pauză, reluare, carantină, eliberare, oprire reflectate | T3 | **trece** |
| REG-03 | registrul agenților | Un agent fără domeniul „agenți” nu se conectează; `registru` oprit forțat e repornit de kernel, agenții activi retrimiși; căderea și repornirea în jurnalul de securitate | T3 | **trece** |
| RES-01 | managerul de resurse | Nodul local cu capacitățile măsurate (RAM liber după servicii, disc, 1 nucleu, fără GPU/NPU); un mandat de 4096 MiB e refuzat la pornire (din kernel și din consolă) cu cifrele reale, în jurnal și în jurnalul de securitate; trei agenți pe același nod, fiecare cu RAM-ul mandatului rezervat; rezervările eliberate la oprire | T3 | **trece** |
| RES-02 | managerul de resurse | `noduri adauga` / `noduri elimina`: un nod de inferență GPU declarat apare NEVERIFICAT, cu sloturile date; nume duplicat, nod de agenți la distanță și eliminarea nodului local refuzate — fără nicio schimbare în kernel | T3 | **trece** |
| RES-03 | managerul de resurse (negativ) | `resurse` e în domeniul protejat „politica de securitate” (niciun mandat nu-l poate conține); tichetele de inferență refuzate oricui în afară de gateway, inclusiv kernelului | T3 | **trece** |
| GW-01 | gateway AI | Trei agenți (`gw_infer`, mandat „rețea locală”) trimit simultan `INFER` și o cerere în flux către același server llama.cpp: toți primesc răspunsul corect, vârful de cereri simultane ≥ 2, evidența pe proces (2 cereri, 0 erori) și consumul în registrul agenților (cereri, tokeni > 0) | T3 | **trece** |
| GW-02 | gateway AI | Flux SSE (`INFER_START`/`INFER_POLL`): textul sosește pe ≥ 2 bucăți; a treia cerere simultană a aceluiași proces e refuzată (maxim 2); un agent nu poate citi fluxurile altor procese (1..=64) nici pe al lui după încheiere; un flux citit până la capăt nu mai există | T3 | **trece** |
| GW-03 | gateway AI | Nod GPU declarat care nu răspunde (10.0.2.103:9000): GPU preferat → prima încercare pe GPU, nodul marcat CĂZUT, o singură reîncercare pe CPU, cădere marcată, răspuns corect; GPU obligatoriu fără GPU → refuz explicit („nu se simulează”) | T3 | **trece** |
| GW-04 | gateway AI (negativ) | Un agent cu „rețea locală” încearcă să vorbească direct cu modelul: `llm:8080` și `10.0.2.100:8080` refuzate de `retea` (ecoul 10.0.2.101:7 permis, deci refuzul e selectiv); fiecare refuz exact o dată în jurnal și ca `NetBlocked` de la `retea` | T3 | **trece** |
| GW-05 | gateway AI | Termen de 1 s: eroare explicită după ~1 s, conexiunea închisă, numărată; revenire cu termenul implicit (răspuns corect); nicio cerere rămasă în curs; tichetele eliberate (nodul modelului 0/4 sloturi ocupate) | T3 | **trece** |
| CMP-01 | calcul AI | `BACKENDS`: CPU nativ cu nucleele int8 verificate în inelul 3 (autotestul fixat pe host), fără model → „neimplementat”; `openai-compat-http` = CPU la distanță, disponibil, verificat; GPU și NPU „neimplementat”, neverificate | T3 | **trece** |
| CMP-02 | calcul AI | `INFER` (`AIRequest`/`AIResponse`) cu modelul real: răspuns corect pe CPU; GPU preferat → CPU marcat „fallback”; GPU obligatoriu → refuz explicit („nu se simulează”); cerere invalidă refuzată | T3 | **trece** (model real) |
| CMP-03 | cloud hibrid | ResourceManager din starea reală: agent pe nodul local, inferență pe nodul `llm`, GPU obligatoriu refuzat, eliminarea nodului replasează sarcinile fără a atinge agentul local | T3 | **trece** |
| IMG-01 | imagine | ISO-ul de test pornește în QEMU ca CD și ca disc brut (stick USB), toate testele T3 trec | T3 | **trece** |
| IMG-02 | imagine | ISO-ul pornește într-o VM Proxmox | manual | neverificat |
| SVC-01 | servicii | `log`/`monitor` (procese în inelul 3 din v0.2) răspund la `PING`/`STATUS`, răspunsul vine de la procesul serviciului, refuză etichete necunoscute; `LOG_WRITE` ajunge în jurnal | T3 | **trece** |
| KBD-01 | tastatură | Coduri de scanare set 1 → taste (Shift, Caps Lock, Enter, săgeți, eliberări) | T3 | **trece** |
| CON-01 | consolă | Comenzile consolei de administrare rulează; cele necunoscute sunt respinse | T3 | **trece** |
| USR-01 | user space | `hello` rulează cu CPL 3 (citește CS) și se termină cu 0 prin syscall | T3 | **trece** |
| USR-02 | izolare | `iso_a`/`iso_b`: aceeași adresă virtuală, modele diferite, 50 de comutări, fiecare își vede doar datele | T3 | **trece** |
| USR-03 | izolare (negativ) | Citire din kernel, scriere în memoria fizică mapată, `cli`, scriere în cod → procesul e oprit cu motivul exact; sistemul continuă | T3 | **trece** |
| SYS-01 | syscall (negativ) | Număr necunoscut, pointer în kernel, nemapat, lungime cu depășire, nivel de log invalid, `MemoryMap` de 0, demaparea codului, handle-uri false | T3 | **trece** |
| MEM-04 | memorie proces | 1 MiB zero-inițializat, scriere/citire, demapare, demapare dublă refuzată, peste cotă → `NoMemory`, read-only; cadre libere egale înainte/după 3 procese | T3 | **trece** |
| PRC-01 | procese | `parent` creează `hello` prin `ProcessCreate`; program inexistent → `NotFound`; handle care nu e fabrică → `InvalidHandle` | T3 | **trece** |
| IPC-03 | IPC între procese | 1000 de apeluri RPC `echo_client` → `echo_server`, conținut verificat; handle-ul doar `SEND` nu poate primi și nu se poate trimite pe el însuși | T3 | **trece** |
| CAP-01 | capabilități | Revocare în proces (derivatele dispar, rădăcina rămâne, drepturile nu cresc) și între procese (`holder` își pierde handle-ul) | T3 | **trece** |
| MND-K1 | mandate | Agentul sub mandat: serviciu din domeniu → permis; din afara domeniului → refuzat; memorie peste limită → `NoMemory`; sub-mandat mai mare → refuzat, mai mic → acceptat | T3 | **trece** |
| MND-K2 | oprire de urgență | PAUSE îngheață 2 procese (nu mai primesc procesor), reluarea le repornește, STOP le termină și retrage capabilitățile, ROLLBACK → `Unsupported` | T3 | **trece** |
| MND-K3 | mandate | Mandat de 1 s: kernelul oprește automat agentul la expirare | T3 | **trece** |
| ADM-01 | consolă | `procese`, `programe`, `mandate`, `pauza`, `reia`, `rollback` (fără efect), `opreste` | T3 | **trece** |
| SVC-02 | servicii (negativ) | Serviciul `crashy` cade la o cerere: e oprit singur, clientul primește `ChannelClosed`, `log`/`monitor` răspund în continuare | T3 | **trece** |
| LOG-01 | jurnal | Buffer circular; în modul liniștit doar anunțurile ajung pe ecran; `jurnal 3` afișează 3 linii | T3 | **trece** |
| MND-C1 | consolă | `mandat nou`: 10 întrebări cu valori implicite, mandat creat exact după răspunsuri, delegarea adaugă „alți agenți”, capabilitățile generate corecte | T3 | **trece** |
| MND-C2 | consolă (negativ) | Domeniu protejat, 0 acțiuni, regim necunoscut, ireversibil în afara domeniului, memorie peste limită, domeniu necunoscut, anulare → refuz cu explicație; niciun mandat creat | T3 | **trece** |
| PRC-02 | consolă | `porneste hello` fără mandat (fără capabilități); program inexistent, serviciu, agent fără mandat, mandat inexistent, argumente greșite → refuzate | T3 | **trece** |
| PRC-03 | consolă | `porneste ... --mandat`: mandatul e atașat la creare, exact capabilitățile generate (director + statistici, fără fabrică, plus canalul de conversație doar `RECV` în locul 3); limita de procese aplicată | T3 | **trece** |
| MND-STD | regim standard | `agent_standard`: reversibil executat, serviciu din afara mandatului refuzat, oprirea sub-agentului așteaptă: aprobată → executată, respinsă → neexecutată; o cerere decisă nu poate fi decisă din nou | T3 | **trece** |
| MND-AUT | regim autonom | `agent_autonom`: zero cereri de aprobare, ireversibil pre-autorizat executat, alternativă la limita de memorie (4096 KiB), raport de blocaj în română | T3 | **trece** |
| MND-C3 | oprire de urgență | `pauza`/`reia` pe mandat (agent + sub-agent: fără procesor 1,5 s, apoi reluați) și pe un singur proces; `urmareste` găsește activitatea | T3 | **trece** |
| MND-C4 | oprire de urgență | `opreste <ID>`: agentul și sub-agentul opriți, zero capabilități rămase, pornirea sub mandatul oprit refuzată | T3 | **trece** |
| CAP-02 | capabilități | `opreste proces <PID>`: capabilitățile procesului retrase, restul mandatului continuă; serviciul `log` nu poate fi oprit din consolă | T3 | **trece** |
| MND-C5 | mandate | Mandat de 1 s cu `spin` (fără syscall-uri): oprit de paznicul kernelului; pornirea ulterioară refuzată | T3 | **trece** |
| SEC-01 | securitate | `agent_ostil`: fără fabrică nu creează procese, drepturile nu cresc, monitorul refuzat, 71 de numere de syscall inexistente → `Unsupported`, mandatul neschimbat, linia falsă din jurnal poartă numele agentului, citirea kernelului → oprit | T3 | **trece** |
| CON-03 | consolă | Demonstrație manuală în VM (tastare prin monitorul QEMU): `mandat nou` → `porneste agent_demo` → `urmareste` → `pauza`/`reia` → `opreste`; regim standard cu `aproba`/`respinge` | manual | **trece** (2026-12-12, capturi în docs/img) |
| CON-02 | consolă | Tastare reală prin VNC/monitor QEMU (`sendkey`) → răspuns pe ecran | manual | **trece** (2026-12-12) |

Testele cu starea „definit” nu există încă în cod. Nu se marchează ca trecute până nu rulează.
