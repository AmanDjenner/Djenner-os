# ADR-0009: Aprobarea umană în consolă, paznicul mandatelor și somnul real în scheduler

* Stare: acceptată (v0.2.1, 2026-12-12)
* Completează: ADR-0007 (Mod Autonom), ADR-0008 (spațiul utilizator)

## Context
În v0.2, cererile `AskHuman` (o acțiune ireversibilă în regim standard) erau refuzate, pentru
că nu exista un flux de aprobare. Expirarea unui mandat era verificată doar la syscall-urile
agentului, iar consola nu putea crea mandate și nici porni procese.

## Decizii
1. **Aprobarea blochează agentul în kernel.** Syscall-ul care cere o acțiune ireversibilă în
   regim standard (azi: `ProcessTerminate`) creează o cerere și adoarme agentul până la
   `aproba` / `respinge` din consolă, până la 120 s (după care refuză) sau până la oprirea
   mandatului (cererea e anulată). Agentul nu poate vedea sau decide cererile.
2. **`ProcessTerminate` (0x41) este acțiunea ireversibilă reală** prin care se demonstrează
   regimurile. În lipsa unui sistem de fișiere, nu simulăm „ștergeri”.
3. **Delegarea este o permisiune separată a mandatului**, păstrată în kernel. Fără ea,
   `ProcessCreate` este refuzat, chiar dacă domeniul „alți agenți” e prezent.
   `MandateQuery` o raportează în câmpul de indicatori, fost rezervat (compatibil).
4. **Capabilitățile proceselor pornite din consolă sunt generate din mandat** (`caps_for`).
   Administratorul nu le alege manual, iar un proces fără mandat nu primește niciuna.
5. **Paznicul mandatelor** este un fir al kernelului care, la 250 ms, oprește mandatele
   expirate. O buclă infinită fără syscall-uri nu mai poate depăși durata (testul MND-C5).
6. **Somn real în scheduler** (`sleep_until`): task-ul e blocat și trezit de timer. Înainte,
   `Sleep` și așteptările din kernel țineau task-ul „gata de rulare” într-o buclă `hlt`, ceea ce
   costa până la un tick pentru fiecare comutare a celorlalte task-uri.
7. **Jurnal circular în memorie și ecran liniștit** în consola interactivă. Pe ecran apar doar
   anunțurile (cereri de aprobare, opriri, erori); restul se vede cu `jurnal` și `urmareste`.

## Consecințe
* Administratorul poate face tot ciclul din consolă: creează un mandat, pornește un agent, îl
  urmărește, aprobă sau respinge, suspendă și oprește (teste MND-C1…C5, MND-STD, MND-AUT).
* Expirarea are o precizie de aproximativ 250 ms. Somnul are precizia unui tick (10 ms).
* Rămân deschise: ROLLBACK (fără instantanee), aprobarea din dashboard, un jurnal de audit
  persistent (cel de acum se pierde la repornire), plus faptul că cererile de aprobare sunt
  vizibile doar în consola locală.
