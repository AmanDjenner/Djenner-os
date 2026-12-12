# DJENNER OS — Arhitectură

> Stare: **proiect (etapa 0)**. Documentul descrie ținta. Ce este implementat și testat
> efectiv este marcat explicit; restul este proiectare.

## 1. Principii

1. **Kernel mic, independent de AI.** Kernelul oferă doar mecanisme: execuție, memorie,
   întreruperi, IPC și capabilități. Nu conține modele, nu încarcă modele și nu depinde de ele.
2. **Securitate prin capabilități.** Un task nu are acces „ambiental” la nimic. Orice resursă
   se accesează printr-un handle către o capabilitate cu drepturi explicite, iar drepturile pot
   doar să scadă la derivare (`djenner-abi::cap`, invariant testat exhaustiv).
3. **AI ca serviciu de sistem, nu ca superutilizator.** Agenții AI rulează în user space și
   acționează asupra sistemului **doar** prin Planul de Control, cu permisiuni, politici,
   aprobare umană pentru acțiuni sensibile și jurnal de audit.
4. **Arhitectură proprie.** Nu este derivat din Linux sau Windows: are ABI propriu, format IPC
   propriu și protocol propriu între agenți (DACP).
5. **Ceea ce nu e testat nu e declarat funcțional.** Fiecare componentă are teste: pe host
   (`cargo test`) sau în QEMU (teste de integrare).
6. **Transparență obligatorie.** Agenții pot comunica între ei în forme optimizate (inclusiv
   binare sau învățate), dar **fiecare decizie are o explicație în română simplă**, salvată în
   audit și afișată administratorului. Un mesaj fără explicație nu poate produce o acțiune.
7. **AI fără GPU obligatoriu.** Backend-ul CPU+RAM este obligatoriu; GPU/NPU sunt accelerări
   opționale, interschimbabile și independente de producător.
8. **Performanța se demonstrează, nu se promite.** Comparația cu Windows și Linux se face prin
   benchmark-uri reproductibile (timp de pornire, RAM consumat, CPU, tokens/s, latență, timp de
   încărcare a modelului).
9. **Autonomie în interiorul unui mandat.** Un agent poate primi o sarcină în **Mod Autonom**:
   își planifică singur pașii, instalează, configurează, modifică fișiere, colaborează cu alți
   agenți și reîncearcă, fără aprobări intermediare. Limitele sunt mandatul aprobat de
   administrator (domeniu de acces, limite), domeniile protejate nedelegabile, jurnalul complet
   și oprirea de urgență. Detalii: [docs/AUTONOMY.md](docs/AUTONOMY.md), ADR-0007.

### Moduri de funcționare
* **DJENNER Core** — kernel + servicii de sistem, fără AI. Trebuie să funcționeze singur.
* **DJENNER AI** — Core + AI Runtime, agenți și Plan de Control, activate când există resurse.

### Drumul către hardware
QEMU (dezvoltare) → imagine ISO bootabilă (mod Live) → VM Proxmox → calculator x86-64 real.
Fiecare pas se face doar după ce cel anterior trece testele, iar instalarea pe disc real se face
**doar cu aprobarea administratorului**.

Proiectarea detaliată a kernelului este în [`docs/kernel/`](docs/kernel/), inclusiv comparația
monolit vs microkernel ([`KERNEL_ARCHITECTURE.md`](docs/kernel/KERNEL_ARCHITECTURE.md)).

## 2. Vedere de ansamblu

```text
┌──────────────────────────────────────────────────────────────────────────┐
│  Interfețe utilizator: consolă RO · API · Dashboard (Next.js, extern)     │
├──────────────────────────────────────────────────────────────────────────┤
│  Infrastructură AI (user space)                                          │
│  Orchestrator · Agent Manager · Planning · Memory Engine · AI Runtime    │
│  ── DACP (protocol agenți) ──                                            │
├──────────────────────────────────────────────────────────────────────────┤
│  Plan de Control: politici · aprobare · audit   ◄── singura cale AI→sistem│
├──────────────────────────────────────────────────────────────────────────┤
│  Servicii de sistem (user space): Storage · Network · Users/Perms ·      │
│  Log · Monitor · Update · drivere în user space                          │
├──────────────────────── ABI: syscall + IPC (djenner-abi) ─────────────────┤
│  KERNEL (ring 0, Rust + asm)                                             │
│  CPU init · Memory Manager · Scheduler · Interrupts · IPC · Capabilities │
│  Driver Framework (minimal) · Security Core · Log kernel                 │
├──────────────────────────────────────────────────────────────────────────┤
│  djenner-boot (aplicație UEFI) → BootInfo → kernel                       │
├──────────────────────────────────────────────────────────────────────────┤
│  Hardware x86-64 (QEMU + OVMF în dezvoltare)                             │
└──────────────────────────────────────────────────────────────────────────┘
```

Model: **microkernel cu capabilități**. Pentru v0.1, serviciile de bază rulează ca task-uri de
kernel (ring 0), dar comunică **exclusiv prin IPC**. Astfel, mutarea lor în user space (v0.2)
nu schimbă interfețele.

## 3. Kernel

| Componentă | Director | Responsabilitate | Interfață |
|---|---|---|---|
| Bootloader | `boot/` | Aplicație UEFI: încarcă ELF-ul kernelului, obține harta memoriei, GOP și RSDP, construiește tabelele de pagini (identity + higher half + mapare fizică completă), apelează `ExitBootServices`, sare în kernel | `djenner_abi::boot::BootInfo` |
| CPU init | `kernel/src/arch/x86_64/` | GDT, TSS (stive IST pentru #DF/#NMI/#MC), CPUID, activare NX/SSE, MSR-uri `syscall` | intern |
| Memory Manager | `kernel/src/memory/` | PMM: alocator de cadre (bitmap) din `MemoryRegion::Usable`. VMM: tabele de pagini pe 4 niveluri, spații de adrese per task. Heap kernel (`alloc`) | `FrameAllocator`, `AddressSpace` (trait-uri interne) |
| Interrupt Manager | `kernel/src/interrupts/` | IDT, cele 32 de excepții, Local APIC (timer, EOI), IOAPIC; stub-uri în `naked` asm | `register_irq(vector, handler)` |
| Scheduler | `kernel/src/scheduler/` | Preemptiv, round-robin pe timer APIC (v0.1); priorități și SMP ulterior | `spawn`, `yield_now`, `block/wake` |
| Process Manager | `kernel/src/task/` | Task = spațiu de adrese + tabel de handle-uri + fire | syscall `Exit`, `Sleep` |
| IPC | `kernel/src/ipc/` | Canale bidirecționale, mesaje ≤ 4 KiB, transfer de capabilități (≤ 4), RPC sincron (`ChannelCall`) | `djenner_abi::ipc` |
| Security Core | `kernel/src/cap/` | Tabele de capabilități per task, verificarea drepturilor la fiecare syscall, jurnal de audit append-only | `djenner_abi::cap` |
| Driver Framework | `kernel/src/drivers/`, `drivers/`, `hardware/` | v0.1: serial 16550, timer, framebuffer, toate în kernel. Ulterior: drivere în user space cu capabilități `Irq`/`IoPort`/`Memory` | `Driver` trait (definit în `docs/INTERFACES.md`) |
| Log kernel | `kernel/src/log/` | Inel de mesaje + ieșire serială, format standard | `djenner_abi::log` |

## 4. Infrastructură AI (user space)

| Componentă | Director | Rol |
|---|---|---|
| AI Runtime | `ai/runtime/` | Execută modele. Backend CPU obligatoriu (SIMD AVX2/AVX-512, cuantizare int8/int4). Backend-uri opționale NVIDIA/AMD/NPU prin HAL. Nucleele de calcul pot fi în C/C++ (justificare: SIMD intrinsic și compatibilitate cu formate existente) |
| Model Execution Engine | `ai/runtime/` | Programarea inferenței, batching, gestionarea memoriei pentru tensori |
| Hardware Abstraction Layer | `hardware/` | Descoperă acceleratoarele și expune `ComputeBackend { CPU, CUDA, ROCm, NPU }` |
| AI Orchestrator | `ai/orchestrator/` | Rutează cererile către agenți și modele și aplică cote de resurse |
| Agent Manager | `ai/agents/` | Ciclul de viață al agenților, identitate și capabilități acordate fiecărui agent |
| Memory Engine | `ai/memory/` | Memorie episodică și semantică a agenților (vectori + metadate) |
| Planning Engine | `ai/orchestrator/` | Descompunerea obiectivelor în pași; produce **propuneri**, nu execută direct |
| Protocol DACP | `ai/protocol/` | Comunicare agent↔agent și agent↔sistem (vezi `ai/protocol/DACP.md`) |

### Plan de Control: cum administrează AI-ul sistemul

```text
Agent ──Proposal(DACP)──► Plan de Control ──► Politică ──┬─► auto-aprobat ──► Execuție (IPC către serviciu)
                                                          └─► necesită om ──► Aprobare ──► Execuție
                                     toate etapele ──► Jurnal de audit (append-only, capabilitate AuditLog)
```

* Fiecare agent are o identitate și un set de capabilități **restrânse** (`Rights::restrict`).
* Acțiunile sunt clasificate: `citire`, `modificare reversibilă`, `modificare ireversibilă`.
* Fiecare agent lucrează sub un **mandat** (`core/abi/src/mandate.rs`). În **Mod Standard**,
  acțiunile ireversibile cer aprobare umană. În **Mod Autonom**, aprobarea se dă o singură dată,
  pentru mandat: acțiunile din mandat se execută direct, iar cele din afara lui sunt refuzate
  (docs/AUTONOMY.md).
* Kernelul nu știe ce e un agent: vede doar task-uri cu capabilități. Astfel, AI-ul nu poate
  ocoli securitatea.

### Limitare asumată

Un runtime de inferență are nevoie de fișiere, fire, memorie mare și SIMD, adică de un user
space matur. Până atunci (v0.1–v0.3), **agenții se prototipează în Python pe host/Docker** și
vorbesc DACP. Portarea runtime-ului în DJENNER OS nativ este planificată pentru v0.4.

## 5. Servicii de sistem

Storage Manager, Network Manager, User & Permission Manager, Logging, Monitoring și Update
Manager sunt **servicii IPC**. Fiecare expune etichetele comune (`PING`, `STATUS`, `SHUTDOWN`)
și metode proprii de la `label::SERVICE_BASE` (`0x1000`). Lista completă este în
`docs/INTERFACES.md`.

## 6. Administrare în limba română

* Mesajele de log au etichete în română (`EROARE`, `AVERTIZ`, `INFO`, `DEPANARE`, `DETALIU`).
* Codurile de eroare au `description_ro()`.
* Consola de administrare (v0.2) va avea comenzi în română. Identificatorii din cod rămân în
  engleză, pentru compatibilitate cu uneltele.

## 7. Cloud distribuit (după v1.0)

DACP este proiectat independent de transport: în același nod circulă peste IPC, iar între
noduri peste un transport autentificat (mTLS/QUIC). Orchestratorul va putea delega sarcini
către alte noduri DJENNER. Nimic nu se publică pe internet fără aprobare explicită.

## 8. Platforma de dezvoltare

| Unealtă | Justificare |
|---|---|
| Rust stable | Siguranța memoriei în kernel; targeturile `x86_64-unknown-none`/`-uefi` sunt tier 2 pe stable |
| Assembly (`asm!`, `global_asm!`, `naked`) | Stub-uri de întrerupere, comutare de context, `syscall`/`sysret` |
| QEMU + OVMF | Rularea kernelului fără risc pentru mașina gazdă; ieșire automată prin `isa-debug-exit` |
| Docker | Mediu identic pe Windows și în CI (QEMU, OVMF, clang, Python) |
| LLVM/Clang | Pentru componentele C/C++ din AI Runtime (introdus abia când apar) |
| Python | Prototipuri de agenți și DACP |
| PostgreSQL | Metadate ale Planului de Control și audit persistent pe host (introdus în v0.3, nu înainte) |
| Next.js | Dashboard (introdus după ce există API-ul) |

Deciziile sunt detaliate în `docs/adr/`.

## 9. Stare curentă

| Element | Stare |
|---|---|
| `core/abi` (interfețe boot/syscall/IPC/cap/log/erori) | **Implementat, 24 teste pe host, compilează pentru `x86_64-unknown-none` și `x86_64-unknown-uefi`** |
| Docker dev + QEMU/OVMF | **Verificate**: imaginea se construiește, verificările trec în container, firmware-ul UEFI pornește în QEMU |
| CI GitHub | Scris, **neverificat** (repository-ul nu are încă remote) |
| Bootloader, kernel, servicii, AI | Neimplementate (proiectate aici) |
