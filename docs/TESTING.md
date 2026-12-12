# Strategia de testare

| Nivel | Unde rulează | Comandă | Ce acoperă |
|---|---|---|---|
| T1 — unitare pe host | Windows / Docker / CI | `cargo test --workspace` | Logică pură: `core/abi`, alocatoare, parsere |
| T2 — compilare cross | Windows / Docker / CI | `cargo build -p djenner-abi --target x86_64-unknown-none` | Codul comun nu depinde de `std` |
| T3 — integrare în QEMU | Docker (QEMU + OVMF) | `scripts/qemu-run.sh --test` | Boot, CPU, memorie, întreruperi, scheduler, IPC |
| T4 — calitate | toate | `cargo fmt --check`, `cargo clippy -D warnings` | Stil, avertismente |

`scripts/check.ps1` și `scripts/check.sh` rulează T1, T2 și T4 (inclusiv fmt/clippy/build pentru programele din `user/`).

La v0.2: **28 de teste T3** trec la fiecare pornire în QEMU (`docker compose run --rm qemu`), iar IMG-01 le rulează și din ISO.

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
| ABI-01…26 | `core/abi` | Round-trip-uri, limite, invarianți, layout stabil, numerele syscall-urilor v0.2, `SystemStats` | T1 | **trec** (cu MND: 36/36) |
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
| MEM-03 | mm | `Box`/`Vec`/`String` pe heap-ul kernelului, fără scurgeri | T3 | **trece** |
| INT-01 | int | Timerul APIC la 100 Hz: 45–55 tick-uri în 500 ms (măsurate cu TSC) | T3 | **trece** |
| SCH-01 | sched | 3 task-uri fără cedare progresează în fiecare din 3 ferestre de 100 ms; se termină curat | T3 | **trece** |
| IPC-01 | ipc | 10 000 de drumuri ping-pong între 2 task-uri, conținut și expeditor verificate; debit raportat | T3 | **trece** |
| IPC-02 | ipc + cap | Fără `SEND` → `PermissionDenied`; `derive` nu crește drepturile; transfer fără `GRANT` refuzat; handle invalid; canal închis | T3 | **trece** |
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
| CON-02 | consolă | Tastare reală prin VNC/monitor QEMU (`sendkey`) → răspuns pe ecran | manual | **trece** (2026-12-12) |

Testele cu starea „definit” nu există încă în cod. Nu se marchează ca trecute până nu rulează.
