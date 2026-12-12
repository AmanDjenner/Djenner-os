# Strategia de testare

| Nivel | Unde rulează | Comandă | Ce acoperă |
|---|---|---|---|
| T1 — unitare pe host | Windows / Docker / CI | `cargo test --workspace` | Logică pură: `core/abi`, alocatoare, parsere |
| T2 — compilare cross | Windows / Docker / CI | `cargo build -p djenner-abi --target x86_64-unknown-none` | Codul comun nu depinde de `std` |
| T3 — integrare în QEMU | Docker (QEMU + OVMF) | `scripts/qemu-run.sh --test` | Boot, CPU, memorie, întreruperi, scheduler, IPC |
| T4 — calitate | toate | `cargo fmt --check`, `cargo clippy -D warnings` | Stil, avertismente |

`scripts/check.ps1` și `scripts/check.sh` rulează T1, T2 și T4.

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
| ABI-01…24 | `core/abi` | Round-trip-uri, limite, invarianți, layout stabil | T1 | **trec (24/24)** |
| MND-01…10 | `core/abi::mandate` | Mod Standard/Autonom: execuție în mandat, refuz în afara lui, domenii protejate, limite, oprire de urgență, delegare doar descrescătoare | T1 | **trec (10/10)** |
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
| MEM-03 | mm | `Box`/`Vec`/`String` pe heap-ul kernelului, fără scurgeri | T3 | **trece** |
| INT-01 | int | Timerul APIC la 100 Hz: 45–55 tick-uri în 500 ms (măsurate cu TSC) | T3 | **trece** |
| SCH-01 | sched | 3 task-uri fără cedare progresează în fiecare din 3 ferestre de 100 ms; se termină curat | T3 | **trece** |
| IPC-01 | ipc | 10 000 de drumuri ping-pong între 2 task-uri, conținut și expeditor verificate; debit raportat | T3 | **trece** |
| IPC-02 | ipc + cap | Fără `SEND` → `PermissionDenied`; `derive` nu crește drepturile; transfer fără `GRANT` refuzat; handle invalid; canal închis | T3 | **trece** |
| IMG-01 | imagine | ISO-ul de test pornește în QEMU ca CD și ca disc brut (stick USB), toate testele T3 trec | T3 | **trece** |
| IMG-02 | imagine | ISO-ul pornește într-o VM Proxmox | manual | neverificat |
| SVC-01 | servicii | `log`/`monitor` răspund la `PING`/`STATUS`, refuză etichete necunoscute; `LOG_WRITE` ajunge în jurnal | T3 | **trece** |
| KBD-01 | tastatură | Coduri de scanare set 1 → taste (Shift, Caps Lock, Enter, săgeți, eliberări) | T3 | **trece** |
| CON-01 | consolă | Comenzile consolei de administrare rulează; cele necunoscute sunt respinse | T3 | **trece** |
| CON-02 | consolă | Tastare reală prin VNC/monitor QEMU (`sendkey`) → răspuns pe ecran | manual | **trece** (2026-12-12) |

Testele cu starea „definit” nu există încă în cod. Nu se marchează ca trecute până nu rulează.
