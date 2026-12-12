# Spațiul utilizator și modelul de procese (v0.2)

Decizia: [ADR-0008](../adr/0008-spatiu-utilizator-si-procese.md). ABI: [SYSCALLS.md](SYSCALLS.md).

## Proces = task + spațiu de adrese + capabilități (+ mandat)
* Fiecare proces are PML4 propriu. Jumătatea superioară (intrările 256–511) este partajată cu
  kernelul și accesibilă doar din inelul 0. Jumătatea inferioară aparține procesului.
* Spațiul de capabilități este per task. Procesul nu are acces ambiental: tot ce poate face
  vine din handle-urile primite.
* Un proces poate lucra sub un **mandat** (ADR-0007). Mandatul e atașat de kernel la creare și
  nu poate fi schimbat de proces.

## Harta memoriei unui proces
| Adresă | Conținut | Drepturi |
|---|---|---|
| `0x0` – `0xFFF` | nemapat (pointer nul → eroare de pagină) | — |
| `0x40_0000` | segmentele ELF ale programului | R+X (cod), R (date ro), R+W (date); W+X respins la încărcare |
| `0x1000_0000_0000` | memoria anonimă (`MemoryMap`), cu pagină de gardă între regiuni | R sau R+W, niciodată X |
| sub `0x7FFF_FFF0_0000` | stiva (16 pagini), cu pagină de gardă dedesubt | R+W, NX |

Cota implicită de memorie anonimă este de 64 MiB de proces. Sub un mandat se aplică și limita
`max_memory_mib` a mandatului, pentru tot grupul de procese.

## Protecții hardware activate
* Inelul 3 (`CS = 0x23`, `SS = 0x1B`); `rflags.IOPL = 0`, deci `cli`, `hlt` și `in`/`out` dau
  `#GP`.
* **SMEP** (kernelul nu execută cod utilizator) și **SMAP** (kernelul nu citește din greșeală
  memorie utilizator), dacă procesorul le are; starea apare în jurnal la pornire.
* NX pe toate paginile de date și pe stivă.

## Ciclul de viață
1. `process::spawn` (kernel) sau `ProcessCreate` (syscall, cu fabrica de procese): spațiul de
   adrese este construit, ELF-ul încărcat, capabilitățile **mutate** în procesul nou, mandatul
   atașat. Task-ul pornește suspendat și este eliberat abia când totul e gata.
2. Rulare: preempție la 100 Hz, syscall-uri, IPC.
3. Terminare: `Exit` (cod), excepție în inelul 3 (`Faulted`, cu descrierea în română, inclusiv
   adresa din CR2) sau oprire de urgență (`Killed`). În toate cazurile kernelul retrage
   capabilitățile (cu închiderea canalelor), eliberează memoria și tabelele de pagini și scoate
   procesul din mandat. Testul MEM-04 verifică faptul că nu rămân cadre pierdute.

## Serviciile în spațiul utilizator
`log` și `monitor` sunt programe obișnuite (`user/programs/src/bin/{log,monitor}.rs`), pornite
de kernel la boot. Kernelul păstrează doar registrul de nume (`services.rs`), folosit de
`ServiceConnect` și de consolă.
* Un serviciu defect este oprit singur. Clienții primesc `ChannelClosed`, iar celelalte servicii
  și kernelul continuă (testul SVC-02).
* **Nu există încă repornire automată** a unui serviciu căzut. Este planificată (supervizor).

## Programele din imaginea de boot
`kernel/build.rs` compilează workspace-ul `user/` și include binarele în kernel. Nu există încă
sistem de fișiere (v0.3). Comanda `programe` din consolă le listează.

| Program | Rol |
|---|---|
| `log`, `monitor` | servicii de sistem |
| `hello`, `iso_a`, `iso_b`, `memtest`, `badsys` | teste: inelul 3, izolare, memorie, syscall-uri invalide |
| `attack_*` | teste: acces neautorizat (kernel, memorie fizică, `cli`, scriere în cod) |
| `parent`, `echo_server`, `echo_client`, `revoke_test`, `holder` | teste: procese, IPC, revocare |
| `agent`, `agent_spin` | teste: mandate și oprire de urgență |
| `agent_demo`, `agent_ajutor` | agent de durată și sub-agentul lui, pentru test manual (`porneste agent_demo --mandat <ID>`) |
| `agent_standard`, `agent_autonom` | demonstrația regimurilor Standard (aprobări) și Autonom (alternative, raport de blocaj) |
| `agent_ostil` | test de securitate: încearcă să-și lărgească drepturile și să ajungă la kernel |
| `crashy`, `spin` | teste: serviciu defect, buclă infinită |
