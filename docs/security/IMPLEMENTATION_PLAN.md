# Planul de implementare (v0.5) și riscurile tehnice

## 0. Dependențe
* **v0.4** (ROADMAP): virtio-blk + sistem de fișiere — necesar pentru persistența jurnalului,
  dovezilor, IoC-urilor și incidentelor. Fără el, v0.5 funcționează doar în memorie, cu
  sigilii pe serial (limitare declarată).
* Corecțiile G1/G2 (jurnalul text) sunt mici și pot fi făcute înainte, independent.

## 1. Etape

| Etapă | Conținut | Testele care o închid | Depinde de |
|---|---|---|---|
| **v0.5-A** Jurnalul de securitate | ABI `secev`; `kernel/src/secjournal.rs` (SHA-256 no_std, inel, sigilii, abonați); emiterea la punctele de decizie; syscall-uri 0x84–0x87; `AuditLog{READ,APPEND}`; corecțiile G1/G2; consola `jurnal securitate`, `verifica jurnal`; corectarea `docs/kernel/SECURITY_MODEL.md` (G3) | SECABI-01/02, SECCHAIN-01, SEC-J01…J07 | — |
| **v0.5-B** Detecție | crate `core/sec` (reguli, linii de bază, scor); serviciul `aparare` (abonat, incidente, consola `aparare`, `incidente`); `sec-paznic` (repornire); simulatoarele `atac_*` | SECRULE-*, SECSCORE-01, SEC-E02, ATK-01/02/05/06 (doar detecție) | A |
| **v0.5-C** Răspuns | `ObjectKind::Containment`; `kernel/src/contain.rs`; syscall-uri 0x88–0x8A; controlul de rețea din `retea`; politica de răspuns + aprobare; `carantina`/`elibereaza` | SEC-C01…C07, SEC-E01, ATK-01…06 complet, ATK-10 | B |
| **v0.5-D** Analiza AI | serviciul `analiza` (pachete, schemă, validare, coadă, mod fără AI); explicații RO în `incident` | SECAI-01, SECPOL-01, ATK-07/08/09 | B (C pentru recomandări) |
| **v0.5-E** Intelligence + criminalistică | `intel` (IoC, incidente, corelare, învățare din confirmări); `criminalistica` (cronologie, sigilare, verificare, raport); persistență (dacă v0.4 e gata) | SECCHAIN-01 pe disc, scenarii de reconstrucție pe ATK-01…08 | A, B, v0.4 |
| **v0.5-F** Agenți de securitate + DACP v2 | domeniul `aparare`; `PROPOSE`; `Kind::Intel`; agent AI de investigație (opțional) | DACP2-01, propuneri refuzate/acceptate conform politicii | D, E |

Fiecare etapă: commit doar cu `check.sh` + QEMU + IMG-01 trecute (regula existentă).

## 2. Riscuri tehnice

| Risc | Impact | Atenuare |
|---|---|---|
| Regres de performanță pe căile fierbinți (syscall, IPC) | IPC-01 mai lent | evenimente doar la decizii/refuzuri, nu la fiecare syscall reușit; înregistrare fixă fără alocare; măsurare înainte/după |
| Creșterea TCB-ului (hash, inel, primitive) | bug-uri în kernel | cod mic, `no_std` fără alocare pe calea fierbinte; logica de detecție rămâne în inel 3; teste T1 pentru lanț |
| Blocaje (deadlock) între jurnal și ceilalți subsistemi (SpinLock dezactivează întreruperile) | blocarea sistemului | jurnalul ia un singur lacăt, propriu, niciodată ținut în timpul altor lacăte; `ipc::post` după eliberare |
| Fals pozitive care opresc agenți legitimi | pierdere de muncă | trepte reversibile implicite; carantina expiră; ireversibil cu aprobare |
| Atacatorul învață pragurile | evitare | jitter, ferestre multiple, D13, acumulare pe mandat |
| Injecție de prompt în analizor | explicații false | AI fără acțiuni; validare; marcaje; risc monoton |
| Model lent pe CPU (5–30 s) | analiză întârziată | AI nu e pe calea critică; coadă; mod fără AI |
| Fără disc până la v0.4 | dovezi pierdute la repornire | sigilii pe serial; limitare declarată |
| R-DMA (fără IOMMU) | jurnalul poate fi rescris de un driver compromis | detecție prin sigilii; IOMMU planificat după v0.5 |
| CDE compromis | carantine abuzive | ținte protejate, limită de rată, totul în jurnal, revocarea `Containment` din consolă |
| Serviciile căzute nu se repornesc (azi) | CDE dispare | `sec-paznic` (B) |

## 3. Criteriu de „gata” pentru v0.5
Toate testele din TEST_PLAN.md trec în QEMU de cel puțin 3 ori la rând; ATK-01…10 demonstrate
în VM cu capturi; documentația marchează fiecare componentă „implementat / verificat” doar
după test. Până atunci, starea rămâne „proiectare”.
