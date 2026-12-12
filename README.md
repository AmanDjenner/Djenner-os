# DJENNER OS

Sistem de operare nou, independent de Linux și Windows, proiectat pentru inteligență artificială:
microkernel propriu în Rust pentru x86-64, securitate prin capabilități și AI ca serviciu de
sistem controlat (fără GPU obligatoriu), administrat în limba română.

> **Stare: v0.1 în lucru — M1 și M2 gata.** Bootloaderul UEFI propriu încarcă microkernelul
> DJENNER, care pornește în QEMU, își afișează jurnalul pe ecran și își rulează testele interne.

> Vezi [ROADMAP.md](ROADMAP.md).

![DJENNER OS pornind în QEMU](docs/img/djenner-boot.png)

## Documentație
| Document | Conținut |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Viziune, principii, straturi, componente |
| [ROADMAP.md](ROADMAP.md) | Etape, criterii de acceptare, stare |
| [docs/INTERFACES.md](docs/INTERFACES.md) | Interfețele dintre subsisteme |
| [docs/TESTING.md](docs/TESTING.md) | Strategia și lista testelor |
| [docs/kernel/](docs/kernel/) | Proiectarea kernelului (memorie, scheduler, IPC, HAL, securitate) |
| [docs/adr/](docs/adr/) | Deciziile arhitecturale |
| [ai/protocol/DACP.md](ai/protocol/DACP.md) | Protocolul de comunicare între agenți |

## Pornire rapidă

Pe Windows (necesită doar Rust):
```powershell
.\scripts\check.ps1
```

**Dashboard web** (recomandat), apoi deschideți http://localhost:3000:
```powershell
docker compose up -d dashboard
```

În Docker (Rust + QEMU + OVMF, nimic instalat pe Windows):
```powershell
docker compose build
docker compose run --rm check
docker compose run --rm qemu      # după milestone-urile M1/M2
```

## Structură
```text
boot/        bootloader UEFI (djenner-boot)
kernel/      microkernelul
core/abi/    interfețe binare comune (no_std) — implementat
hardware/    HAL de calcul (CPU/GPU/NPU)
drivers/     drivere
services/    servicii de sistem (log, monitor, storage, net, users, update)
ai/          runtime, orchestrator, agents, memory, protocol
cloud/       extindere distribuită
security/    politici, Plan de Control, audit
api/         API extern
dashboard/   interfața web (Next.js)
tests/       teste de integrare
docs/        documentație
scripts/     build, verificări, QEMU
docker/      mediul de dezvoltare
```
