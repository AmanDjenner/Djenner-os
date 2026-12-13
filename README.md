# DJENNER OS

Sistem de operare nou, independent de Linux și Windows, proiectat pentru inteligență artificială:
microkernel propriu în Rust pentru x86-64, securitate prin capabilități și AI ca serviciu de
sistem controlat (fără GPU obligatoriu), administrat în limba română.

> **v0.5 (în verificare pentru release, neetichetat):** registrul agenților, managerul de
> resurse, gateway-ul AI și fundația Cyber Defense Engine (jurnal de securitate în kernel,
> detecție deterministă și pe profiluri, incidente persistente, carantină cu expirare, izolare
> de rețea și limite de resurse aplicate de kernel, mod fără model). 104 teste QEMU trec; testat
> doar în QEMU, nu pe hardware real. Vezi [docs/security/](docs/security/README.md).
>
> **Stare: v0.4.0 verificat în QEMU** (69 de teste interne, persistență după repornire,
> imagine ISO): stocare persistentă (disc virtio, sistem de fișiere DJFS, jurnal cu lanț
> SHA-256), memoria agenților păstrată între porniri, abstracția de calcul AI (CPU obligatoriu;
> GPU/NPU doar interfață, neimplementate) și registrul nodurilor pentru cloudul hibrid. Niciun
> model nu rulează încă nativ în DJENNER: inferența se face pe un server local din laborator.
> Vezi [CHANGELOG.md](CHANGELOG.md).
>
> **v0.2.1:** Din consolă puteți crea un mandat, porni un agent sub
> el, urmări activitatea lui, aproba sau respinge acțiunile ireversibile și opri tot grupul
> ([docs/CONSOLE.md](docs/CONSOLE.md)).
>
> **v0.2:** Bootloader UEFI propriu și microkernel cu procese
> izolate în inelul 3 (SMEP/SMAP), un ABI de 20 de syscall-uri, IPC cu capabilități mutate în
> mesaje și revocare pe arbore. Serviciile `log` și `monitor` rulează în spațiul utilizator.
> Mandatele agenților sunt aplicate de kernel și există oprire de urgență (pauză, oprire).
> 42 de teste interne trec la fiecare pornire. Încă lipsesc: revenirea (rollback), repornirea
> automată a serviciilor și orice model AI care rulează efectiv. Sistemul nu a fost testat pe
> hardware real sau în Proxmox.

> Vezi [ROADMAP.md](ROADMAP.md).

![DJENNER OS pornind în QEMU](docs/img/djenner-boot.png)

## Documentație
| Document | Conținut |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Viziune, principii, straturi, componente |
| [MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md) | Obiectivele acceptate, straturile și starea lor, harta ADR-urilor |
| [docs/architecture/HYBRID_AI_CLOUD.md](docs/architecture/HYBRID_AI_CLOUD.md) | Cloudul AI hibrid: noduri, backend-uri, plasare (pregătire v0.4) |
| [ROADMAP.md](ROADMAP.md) | Etape, criterii de acceptare, stare |
| [docs/INTERFACES.md](docs/INTERFACES.md) | Interfețele dintre subsisteme |
| [docs/TESTING.md](docs/TESTING.md) | Strategia și lista testelor |
| [docs/kernel/](docs/kernel/) | Proiectarea kernelului (memorie, scheduler, IPC, HAL, securitate) |
| [docs/kernel/SYSCALLS.md](docs/kernel/SYSCALLS.md) | ABI-ul syscall-urilor |
| [docs/kernel/USERSPACE.md](docs/kernel/USERSPACE.md) | Procese, izolare, servicii în spațiul utilizator |
| [CHANGELOG.md](CHANGELOG.md) | Ce s-a schimbat în fiecare versiune |
| [docs/CONSOLE.md](docs/CONSOLE.md) | Consola de administrare: comenzi, mandate, agenți, exemple |
| [docs/adr/](docs/adr/) | Deciziile arhitecturale |
| [ai/protocol/DACP.md](ai/protocol/DACP.md) | Protocolul de comunicare între agenți |
| [docs/NETWORK_ARCHITECTURE.md](docs/NETWORK_ARCHITECTURE.md) | Driverul virtio-net, stiva de rețea, laboratorul izolat |
| [docs/AI_RUNTIME.md](docs/AI_RUNTIME.md) | Serviciul AI, modelul local (llama.cpp), runtime-ul de agent, instalarea pe Windows |
| [docs/AGENT_COMMUNICATION.md](docs/AGENT_COMMUNICATION.md) | Conversația cu agenții, serviciul `ai`, DACP |
| [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) | Ce nu poate face un agent AI și ce îl împiedică |
| [docs/security/](docs/security/README.md) | Cyber Defense Engine (ADR-0012): starea pe componente (implementat / testat / neimplementat), constatările G1–G10 |
| [docs/AUTONOMY.md](docs/AUTONOMY.md) | Mod Standard / Mod Autonom: mandate, domenii protejate, oprire de urgență |

## Pornire rapidă

Pe Windows (necesită doar Rust):
```powershell
.\scripts\check.ps1
```

**Încercați sistemul** — DJENNER pornește cu consola de administrare, iar ecranul apare în
browser la http://localhost:6080/vnc.html?autoconnect=1&resize=scale (doar local):
```powershell
docker compose up -d vm
```
Un agent sub mandat, în patru comenzi:
```text
djenner> mandat nou                         (asistent cu întrebări; primiți un ID, ex. 15)
djenner> porneste agent_demo --mandat 15    (agentul pornește izolat, în inelul 3)
djenner> urmareste 15                       (activitatea în timp real; orice tastă: ieșire)
djenner> spune 52 ce faci                   (conversație: răspunsuri programate, încă fără AI)
djenner> pauza 15 · reia 15 · opreste 15    (oprirea de urgență)
```
Toate comenzile, cu exemple: [docs/CONSOLE.md](docs/CONSOLE.md) (`ajutor` în consolă).

![Agent sub mandat în consola DJENNER](docs/img/djenner-mandat.png)

![Consola DJENNER](docs/img/djenner-consola.png)

**Dashboard web**, apoi deschideți http://localhost:3000:
```powershell
docker compose up -d dashboard
```

În Docker (Rust + QEMU + OVMF, nimic instalat pe Windows):
```powershell
docker compose build
docker compose run --rm check
docker compose run --rm qemu      # pornește kernelul și rulează testele interne
```

**Imagine bootabilă** (ISO UEFI, pentru QEMU/Proxmox; poate fi scrisă pe un stick USB):
```powershell
docker compose run --rm dev bash scripts/make-image.sh     # -> target/image/djenner-os.iso
docker compose run --rm dev bash scripts/image-test.sh     # testul IMG-01
```
Imaginea se află în volumul Docker `target-linux`; copierea pe un stick USB rămâne o decizie
a administratorului.

## Structură
```text
boot/        bootloader UEFI (djenner-boot)
kernel/      microkernelul
user/        programele din spațiul utilizator (djenner-rt + servicii + programe de test)
core/abi/    interfețe binare comune (no_std)
core/elf/    cititor ELF64 (folosit de bootloader)
core/mm/     algoritmii de memorie (cadre, heap), testați pe host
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
