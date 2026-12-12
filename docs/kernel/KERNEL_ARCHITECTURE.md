# Arhitectura kernelului DJENNER

## Alegerea tipului de kernel

| Criteriu | Monolitic | Microkernel (ales) |
|---|---|---|
| Izolarea defectelor | Un driver sau serviciu defect oprește tot sistemul | Serviciul defect se repornește; kernelul rămâne în funcțiune |
| Izolarea agenților AI | Grea: totul împarte spațiul kernelului | Naturală: fiecare agent e un task cu capabilități proprii |
| Suprafața de atac în ring 0 | Mare (drivere, FS, rețea) | Mică (memorie, scheduler, IPC, capabilități) |
| Actualizări independente | Necesită repornire | Serviciile se pot înlocui la cald |
| Performanță | Apeluri directe, fără cost IPC | Cost IPC per operație; atenuat prin mesaje mari, memorie partajată, RPC sincron |
| Complexitatea inițială | Mai mică | Mai mare (IPC și capabilități trebuie corecte de la început) |
| Testabilitate | Componente cuplate | Fiecare serviciu se testează separat prin interfața IPC |

**Decizie:** microkernel cu capabilități. Cerințele proiectului (izolarea fiecărui agent AI,
recuperarea după erori, actualizări independente, AI fără acces ambiental) favorizează clar
microkernelul. Costul IPC este riscul principal, așa că îl măsurăm din v0.1 (testul IPC-01
raportează mesaje/secundă) și optimizăm pe date, nu pe presupuneri.

**v0.1:** serviciile rulau temporar ca task-uri de kernel, dar comunicau **numai** prin IPC.
**v0.2:** serviciile `log` și `monitor` sunt procese în inelul 3, cu interfețele neschimbate.
Kernelul păstrează doar registrul de nume. Vezi [USERSPACE.md](USERSPACE.md) și ADR-0008.

## Structura codului

Structura reală, la v0.2 (fișiere plate în `kernel/src/`):

| Fișier | Rol |
|---|---|
| `main.rs`, `tests.rs`, `usertests.rs`, `consoletests.rs` | pornire, testele T3 |
| `gdt.rs`, `interrupts.rs`, `apic.rs`, `pit.rs`, `arch.rs` | CPU, întreruperi, timer |
| `memory.rs` | cadre, pagini, heap, spații de adrese utilizator |
| `scheduler.rs` | task-uri, preempție, suspendare, comutarea CR3/RSP0 |
| `syscall.rs` | intrarea `syscall`, validarea argumentelor, cele 20 de apeluri |
| `process.rs` | încărcarea ELF, ciclul de viață al proceselor, memoria anonimă |
| `ipc.rs`, `cap.rs` | canale, mesaje cu capabilități, RPC; arborele de capabilități, revocare |
| `mandate.rs` | mandatele agenților, cererile de aprobare, paznicul expirării, oprirea de urgență |
| `services.rs` | registrul serviciilor din spațiul utilizator |
| `shell.rs`, `shell_admin.rs`, `keyboard.rs`, `console.rs`, `serial.rs`, `log.rs` | consola de administrare în română (docs/CONSOLE.md), jurnalul circular |

Structura inițială planificată (pentru comparație):

```text
kernel/
  Cargo.toml                # target x86_64-unknown-none, workspace propriu
  linker.ld                 # kernel la 0xFFFF_FFFF_8000_0000
  src/
    main.rs                 # kernel_main(&BootInfo) -> !
    arch/x86_64/            # GDT, TSS, IDT, APIC, MSR, asm (context switch, syscall entry)
    memory/                 # PMM (cadre), VMM (pagini), heap
    interrupts/             # excepții, IRQ, dispatch
    scheduler/              # task-uri, cozi, preempție
    ipc/                    # canale, cozi de mesaje
    cap/                    # tabele de capabilități, audit
    drivers/                # serial, timer, framebuffer (v0.1, în kernel)
    log/                    # jurnal + ieșire serială
    panic.rs                # panic handler: log + oprire / ieșire QEMU
    tests/                  # teste de integrare rulate în QEMU (feature `qemu-test`)
```

## Secvența de pornire

1. UEFI → `djenner-boot` (`BOOTX64.EFI`).
2. Bootloaderul citește `\djenner\kernel.elf`, încarcă segmentele, construiește tabelele de
   pagini, harta memoriei și `BootInfo`, apoi apelează `ExitBootServices` și sare în kernel.
3. `kernel_main`: serial → log → `BootInfo::validate` → GDT/TSS/IDT → PMM → VMM → heap
   → `syscall` (SMEP/SMAP) → scheduler (cu task-ul inactiv) → APIC/timer → procesele
   serviciilor `log` și `monitor` în inelul 3 → teste / consola de administrare.
4. Panic: mesaj pe serial cu subsistemul și locația, apoi `hlt` (sau codul QEMU 35 în teste).

## Documente detaliate
* [MEMORY_DESIGN.md](MEMORY_DESIGN.md)
* [SCHEDULER_DESIGN.md](SCHEDULER_DESIGN.md)
* [IPC_DESIGN.md](IPC_DESIGN.md)
* [SYSCALLS.md](SYSCALLS.md)
* [USERSPACE.md](USERSPACE.md)
* [HARDWARE_ABSTRACTION.md](HARDWARE_ABSTRACTION.md)
* [SECURITY_MODEL.md](SECURITY_MODEL.md)
