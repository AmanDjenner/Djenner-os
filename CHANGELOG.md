# Jurnalul schimbărilor

Doar ce a fost verificat apare ca „gata”. Detaliile testelor: docs/TESTING.md.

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
* ROLLBACK (nu există instantanee); fluxul de aprobare `AskHuman` (cererile sunt refuzate).
* Repornirea automată a serviciilor căzute.
* `HandleRevoke` nu atinge capabilitățile aflate în mesaje încă neprimite.
* IPC neblocant (`WouldBlock`), cote CPU, SMP, sistem de fișiere (programele sunt incluse în kernel).
* Niciun model AI nu rulează încă în DJENNER (runtime-ul AI: v0.4).

## v0.1 — 2026-12-12 (verificat în QEMU)
Bootloader UEFI, kernel cu GDT/IDT/TSS, memorie (cadre, pagini, heap), APIC, scheduler preemptiv,
IPC cu capabilități, servicii `log`/`monitor` ca fire ale kernelului, imagine ISO, dashboard web,
consolă de administrare în română, interfața mandatelor (`core/abi/src/mandate.rs`).
