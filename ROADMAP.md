# DJENNER OS — Roadmap

Fiecare etapă se încheie doar când testele ei trec. Bifele se pun numai după verificare.

## Etapa 0 — Fundația (în curs)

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

## v0.2 — User space
Ring 3, `syscall`/`sysret`, încărcător ELF pentru programe, servicii mutate în user space,
consolă de administrare în română.
Pentru Modul Autonom (docs/AUTONOMY.md): revocarea capabilităților (arbore de derivare) și
gruparea task-urilor unui mandat, ca oprirea de urgență să le poată îngheța sau termina împreună.

## v0.3 — Stocare și rețea
Driver virtio-blk + sistem de fișiere simplu; virtio-net + stivă TCP/IP minimală; drivere în
user space. PostgreSQL pe host pentru metadatele Planului de Control.

## v0.4 — AI Runtime nativ
Backend CPU (SIMD) care rulează un model mic cuantizat în DJENNER OS; HAL cu detectarea
acceleratoarelor; primul backend GPU opțional.

## v0.5 — Agenți și Plan de Control
Agent Manager, Planning Engine, Memory Engine; DACP nativ; politici, aprobare și audit
persistent; API și dashboard Next.js.
Mandate (Mod Standard / Mod Autonom) gestionate din dashboard, jurnal live al acțiunilor agenților,
butonul de oprire de urgență (pauză / oprire / revenire), rapoarte de blocaj în română.

## v1.0 — Hardware real
Pornire pe x86-64 fizic (după validarea completă în QEMU și **doar cu aprobare**), SMP,
stabilitate și actualizări. Ulterior: cloud AI distribuit.
