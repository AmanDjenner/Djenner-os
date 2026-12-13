# DJENNER OS — Roadmap

Fiecare etapă se încheie doar când testele ei trec. Bifele se pun numai după verificare.

## Etapa 0 — Fundația

- [x] Structura repository-ului
- [x] `ARCHITECTURE.md`, `ROADMAP.md`, ADR-uri, `docs/INTERFACES.md`, `docs/TESTING.md`
- [x] Interfețele binare în `core/abi`: 24 de teste pe host, compilare pentru `none` și `uefi`
- [x] Specificația DACP (`ai/protocol/DACP.md`)
- [x] Imaginea Docker de dezvoltare construită; `check` trece în container (QEMU 7.2, OVMF, rustc 1.100.1, clang 14, Python 3.11)
- [x] QEMU + OVMF verificate în container: firmware-ul UEFI pornește până la `UEFI Interactive Shell v2.2`
- [ ] CI GitHub verificat *(workflow-ul există; job-ul nu pornește: contul GitHub e blocat din cauza facturării — de rezolvat de proprietar)*

## v0.1 — Kernelul pornește în QEMU (încheiat în QEMU, 2026-12-12)

| # | Milestone | Criteriu de acceptare (test) | Stare |
|---|---|---|---|
| M1 | `djenner-boot` (UEFI) | QEMU+OVMF afișează pe serial `boot: BootInfo predat`; `BootInfo::validate()` trece în kernel | gata — încarcă kernel.elf, tabele de pagini (W^X), ExitBootServices, predă BootInfo; test BOOT-01 |
| M2 | Kernel minimal + log serial | Linie `INFO boot: DJENNER OS v0.1` pe serial; QEMU iese cu codul de succes | gata — log pe serial + consolă grafică cu font propriu (diacritice), ceas TSC calibrat |
| M3 | CPU init (GDT, TSS, IDT) | Test: `int3` provocat → handler → revenire; `#DF` pe stivă IST nu produce triple fault | gata — GDT/TSS cu 3 stive IST, IDT cu 256 de vectori (stub-uri generate), teste CPU-01/02/03; depășirea reală a stivei (CPU-02b) verificată după M4 |
| M4 | Memory Manager | Teste: alocare/eliberare a 10 000 de cadre fără scurgeri; maparea și demaparea unei pagini; heap `Vec`/`Box` funcțional | gata — PMM bitmap, VMM map/unmap/translate, heap 8 MiB (`core/mm`, 9 teste pe host); MEM-01/02/03 trec în QEMU |
| M5 | Întreruperi hardware | Timer APIC: ≥ 100 tick-uri numărate în 1 s ±10 % | gata — APIC local (MMIO necache-uit), PIC 8259 mascat, timer calibrat cu PIT; INT-01: 51 tick-uri în 500 ms |
| M6 | Scheduler | 3 task-uri preemptate round-robin; fiecare progresează | gata — fire ale kernelului cu stive proprii, comutare la ieșirea din întrerupere, cedare voluntară (`int 0x81`); SCH-01 trece |
| M7 | IPC + capabilități | Ping-pong între 2 task-uri pe canal, 10 000 de mesaje; trimiterea fără `SEND` → `PermissionDenied` | gata — canale cu cozi de 64, blocare fără treziri pierdute, spații de capabilități per task, `derive`/`transfer`; IPC-01 (~568 000 mesaje/s în QEMU TCG) și IPC-02 trec |
| M8 | Servicii de bază | Serviciile `log` și `monitor` răspund la `PING`/`STATUS` prin IPC | gata — `log` și `monitor` ca task-uri separate, doar prin IPC, răspunsuri text în română; SVC-01 trece |
| M9 | Imagine bootabilă | Imagine disc/ISO UEFI care pornește în QEMU și într-o VM Proxmox | gata în QEMU — `scripts/make-image.sh` produce un ISO UEFI hibrid (17 MiB); IMG-01 îl pornește ca CD și ca disc brut. **Proxmox: neverificat** (necesită o VM Proxmox) |

## Pista paralelă L — laboratorul AI pe host (Docker)
Docker nu rulează kernelul DJENNER. Laboratorul servește la prototiparea părții AI până când
kernelul o poate găzdui nativ. Fiecare componentă se adaugă doar când are cod care o folosește:

| # | Ce | Tehnologie propusă |
|---|---|---|
| L1 | Inferență locală pe CPU | llama.cpp (server) |
| L2 | Orchestrator + agenți prototip + DACP | Python |
| L3 | Plan de Control: propuneri, aprobare, audit cu explicații în română | Python + PostgreSQL |
| L4 | Memorie semantică a agenților | pgvector |
| L5 | Dashboard — **v0 gata**: stare, teste, pornire QEMU din browser (ADR-0006) | Next.js |
| L6 | Monitorizare | Prometheus + Grafana |

## Benchmark-uri (din v0.4)
Aceeași sarcină AI pe Windows, Linux și DJENNER OS, pe același hardware: timp de pornire, RAM
consumat, utilizare CPU, tokens/s, latență și timpul de încărcare a modelului. Rezultatele se
publică în `docs/benchmarks/` doar după măsurare.

## v0.2 — User space, izolarea proceselor, mandate în kernel (încheiat în QEMU, 2026-12-12)

| # | Obiectiv | Criteriu (test) | Stare |
|---|---|---|---|
| U1 | Inelul 3 + `syscall` | Programul rulează cu CPL 3 și se termină prin syscall (USR-01) | gata — SMEP și SMAP active |
| U2 | Izolarea memoriei | Două procese, aceeași adresă, date separate (USR-02); acces la kernel/`cli`/scriere în cod → doar procesul e oprit (USR-03) | gata |
| U3 | ABI de syscall stabil și documentat | 19 apeluri, argumente și drepturi validate; 9 cazuri invalide (SYS-01) | gata — docs/kernel/SYSCALLS.md |
| U4 | Procese | Creare din kernel și prin syscall (PRC-01), ieșire, memorie per proces fără scurgeri (MEM-04) | gata |
| U5 | IPC între procese izolate | 1000 de apeluri RPC, handle doar `SEND` (IPC-03) | gata — ~50 µs/apel în QEMU TCG |
| U6 | Revocarea capabilităților | Arborele derivat dispare, inclusiv din alt proces (CAP-01) | gata |
| U7 | Servicii în spațiul utilizator | `log`/`monitor` ca procese (SVC-01); serviciul defect nu blochează sistemul (SVC-02) | gata — **fără repornire automată** |
| U8 | Mandate aplicate de kernel | Domeniu, memorie, procese, delegare (MND-K1); expirare (MND-K3) | gata — `AskHuman` refuzat (fără flux de aprobare) |
| U9 | Oprire de urgență | PAUSE/reluare, STOP cu retragerea drepturilor (MND-K2); din consolă (ADM-01) | gata — **ROLLBACK neimplementat** (răspunde `Unsupported`) |
| U10 | Fundația AI | Agenții sunt procese obișnuite sub mandat; niciun model AI nu rulează încă | doar fundația; runtime-ul AI vine în v0.4 |

## v0.2.1 — Administrarea agenților din consolă (încheiat în QEMU, 2026-12-12)

| Obiectiv | Test | Stare |
|---|---|---|
| `mandat nou`: asistent, validare în kernel, ID unic, permisiuni afișate | MND-C1, MND-C2 | gata |
| `porneste <program> [--mandat <ID>]`: politică de lansare, capabilități generate din mandat | PRC-02, PRC-03 | gata |
| `procese`, `proces`, `opreste proces`, `pauza/reia proces`, `mandate`, `mandat`, `urmareste`, `jurnal` | MND-C3, CAP-02, LOG-01 | gata |
| Regim standard: confirmarea acțiunilor ireversibile (`cereri`, `aproba`, `respinge`) | MND-STD | gata — acțiunea reală: oprirea unui sub-agent (`ProcessTerminate`) |
| Regim autonom: fără aprobări, alternative, raport de blocaj | MND-AUT | gata |
| Oprire și expirare (paznicul kernelului) | MND-C4, MND-C5 | gata |
| Agent ostil | SEC-01 | gata |
| Agent de durată pentru test manual (`agent_demo` + `agent_ajutor`) | demonstrație manuală în VM | gata |
| ROLLBACK | — | **neimplementat** (fără instantanee) |

## v0.3 — Rețea, comunicare AI și model local (verificat în QEMU)
| Criteriu | Verificare | Stare |
|---|---|---|
| Driver virtio-net în user space (PCI, virtqueues, MSI-X, reset) | NET-01, NET-02 | gata |
| Ethernet, ARP, IPv4, ICMP, UDP, TCP, DHCP, DNS (smoltcp) | NET-02…NET-07 | gata |
| Consola de rețea: `retea`, `interfete`, `ip`, `ping`, `dns`, `conexiuni` | demonstrație în VM | gata |
| Serviciul AI cu llama.cpp real, conversații separate, erori, deconectare | AI-01…AI-05 | gata |
| Runtime de agent: sarcină → model → acțiuni verificate de kernel → raport | AGT-01…AGT-03 | gata |
| Memorie episodică / semantică (fără învățare neuronală) | AGT-01 (istoric) | gata (nepersistentă) |
| DACP între agenți: descoperire, sarcini, rezultate, colaborare, delegare, verificarea identității și a mandatului | DACP-01, DACP-02, AGT-04 | gata (părinte → sub-agent) |
| Streaming al răspunsurilor | — | **neimplementat** |
| virtio-blk + sistem de fișiere | STO-01…06 | făcut în v0.4 |

## v0.4 — Fundația arhitecturii (verificat în QEMU, 2026-12-13)
| Criteriu | Verificare | Stare |
|---|---|---|
| Driver virtio-blk în inelul 3 (`stocare`) | STO-01, IMG-01 (disc de boot virtio ignorat) | gata |
| Sistem de fișiere DJFS: CRC pe bloc, copiere la scriere, spații de nume, doar-adăugare | STORE-H, STO-02 | gata |
| Citire/scriere securizată: identitate dată de kernel, domeniul „lucru”, nume validate | STO-03, STO-04 | gata |
| Separarea datelor între agenți, schimb controlat (partajare de citire jurnalizată) | STO-03 | gata |
| Jurnal persistent cu lanț SHA-256, carantină la ruptură | STO-06, PER-01 | gata (protejat de inelul 3, nu de kernel) |
| Persistența memoriei agenților, recuperarea contextului după repornire | STO-05, PER-01 | gata |
| Integritatea datelor (corupție brută și modificare cu CRC recalculat) | STORE-H, PER-01 | gata |
| ComputeBackend / InferenceProvider / AIRequest / AIResponse, independent de motor | CMP-01, CMP-02, COMPUTE-H | gata |
| Backend CPU nativ: nuclee int8 verificate în inelul 3 | CMP-01 | gata (fără model) |
| GPU / NPU: interfață, raportare onestă, refuz la „obligatoriu” | CMP-01, CMP-02 | interfață; **fără implementare** |
| NodeDescriptor / AgentPlacement / ResourceManager | CMP-03, COMPUTE-H | gata (registru local) |
| G1 reparat; G2 parțial | STO-04 | vezi docs/security/GAP_ANALYSIS.md |

### Obiectivele inițiale v0.4 încă neîndeplinite (păstrate, nu eliminate)
Formularea inițială a v0.4 („AI Runtime nativ”): *backend CPU (SIMD) care rulează un model mic
cuantizat în DJENNER OS; HAL cu detectarea acceleratoarelor; primul backend GPU opțional.*
* Model rulat nativ — **neîndeplinit**: cere salvarea stării FPU/SSE în kernel (ADR nou),
  SIMD în inelul 3 și încărcarea unui model de pe disc (DJFS există acum).
* HAL cu detectarea acceleratoarelor — **parțial**: raportarea `BackendInfo`; nicio detecție.
* Primul backend GPU — **neîndeplinit**.
Rămân obiective pentru o versiune viitoare (v0.4.x sau v0.5, după aprobarea administratorului).

## v0.5 — Agenți și Plan de Control
Agent Manager, Planning Engine, Memory Engine; DACP nativ; politici, aprobare și audit
persistent; API și dashboard Next.js.
Mandate (Mod Standard / Mod Autonom) gestionate din dashboard, jurnal live al acțiunilor agenților,
butonul de oprire de urgență (pauză / oprire / revenire), rapoarte de blocaj în română.

**Stare (2026-12-13):** în verificare pentru release, neetichetat. Gata și testate în QEMU:
registrul agenților, managerul de resurse, gateway-ul AI, fundația CDE (ADR-0012, ADR-0016),
P1–P4, modul fără model. Neîndeplinite din formularea de mai sus: Planning Engine, API și
dashboard Next.js pentru mandate, revenirea (rollback).

## v1.0 — Hardware real
Pornire pe x86-64 fizic (după validarea completă în QEMU și **doar cu aprobare**), SMP,
stabilitate și actualizări. Ulterior: cloud AI distribuit.
