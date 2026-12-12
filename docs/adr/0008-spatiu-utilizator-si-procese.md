# ADR-0008: Spațiul utilizator, procesele și aplicarea mandatelor în kernel

* Stare: acceptată (v0.2, 2026-12-12)
* Legături: ADR-0002 (microkernel cu capabilități), ADR-0004 (AI în user space), ADR-0007 (Mod Autonom)

## Context
În v0.1 serviciile rulau ca fire ale kernelului, iar regulile mandatelor existau doar ca
bibliotecă testată pe host. Pentru agenți AI izolați este nevoie de procese în inelul 3, cu
memorie separată, și de un kernel care aplică singur mandatul. Un agent nu trebuie să se poată
„auto-limita” doar prin bună-credință.

## Decizii
1. **Intrarea în kernel cu `syscall`/`sysret` MSR, ieșirea cu `iretq`.** Punctul de intrare
   construiește același cadru ca o întrerupere (vectorul software `0x100`) și sare în rutina
   comună. Astfel există un singur drum de ieșire și un singur loc de comutare a contextului.
   Costul (`iretq` față de `sysret`) este acceptat până când măsurătorile arată altceva.
2. **Un PML4 per proces, cu jumătatea de kernel partajată.** Intrările 256–511 sunt create la
   pornire și copiate în fiecare spațiu nou, deci modificările kernelului se văd peste tot.
3. **Kernelul accesează memoria utilizator prin harta fizică, după validarea întregului
   interval.** SMAP rămâne activ permanent: kernelul nu are motiv să atingă adresele
   utilizator direct.
4. **Capabilitățile sunt mutate, nu copiate**, la crearea proceselor și în mesaje. Mutarea se
   face atomic sub lacătul canalului: un mesaj respins nu pierde capabilitățile.
5. **Arbore de derivare cu identificatori globali.** `HandleRevoke` retrage toți descendenții,
   în orice proces. Fiecare capabilitate poartă eticheta mandatului procesului care o deține,
   astfel ca STOP să poată retrage tot ce a primit sau a dat mai departe grupul.
6. **Mandatele sunt obiecte de kernel** (`kernel/src/mandate.rs`) care folosesc aceeași logică
   `Mandate::decide` / `can_delegate` din `core/abi`, testată pe host. Kernelul verifică
   domeniul, acțiunile, durata, memoria, numărul de procese și delegarea.
7. **Oprirea de urgență rulează în firul kernelului** (consola de administrare). Nu există
   niciun syscall care să o atingă sau să modifice un mandat, deci un agent nu o poate bloca.
   PAUSE este reversibil, iar STOP retrage întâi capabilitățile, apoi termină procesele.
   **ROLLBACK răspunde explicit `Unsupported`:** fără instantanee reale, o revenire ar fi o
   minciună.
8. **Cererile care necesită aprobare umană (`AskHuman`) sunt refuzate în v0.2**, cu explicație
   în jurnal. Fluxul de aprobare vine odată cu Planul de Control (v0.5).
9. **Programele sunt incluse în kernel la compilare** până la apariția unui sistem de fișiere.

## Consecințe
* Un proces defect sau ostil este oprit singur, cu motivul în română. Testele USR-03 și SVC-02
  verifică acest lucru.
* Costul unui apel RPC între procese în QEMU TCG este de aproximativ 50 µs (IPC-03). Este
  măsurat, nu optimizat.
* Rămân deschise: repornirea automată a serviciilor, capabilitățile aflate în mesaje încă
  neprimite (nu sunt atinse de `HandleRevoke`, doar de distrugerea canalului), instantaneele
  pentru ROLLBACK, fluxul de aprobare și SMP.
