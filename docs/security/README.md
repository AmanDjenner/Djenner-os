# DJENNER Cyber Defense Engine — documentație

**Stare (v0.5):** fundația CDE este **implementată și testată în QEMU** (nu pe hardware real).
Documentele de mai jos au fost scrise ca proiectare în v0.3.0; tabelul următor spune ce s-a
implementat de atunci și ce a rămas proiectare. Doar ce are un test care trece apare ca
„testat”.

| Componentă | Stare | Teste (QEMU, dacă nu se spune altfel) |
|---|---|---|
| Jurnalul de securitate în kernel (`secjournal`): înregistrări de 160 o, lanț SHA-256, sigilii pe serial, copie pe disc continuă între porniri | implementat, testat | SEC-01..07, PER-01, `djenner-sec` (host) |
| Evenimentele pierdute (inel de 4096): numărate, declarate (`AnalysisGap`), prioritate pentru cele critice, golurile de pe disc declarate | implementat, testat | LOSS-01, LOSS-02, PER-01 |
| `aparare`: detectoare deterministe D1, D2, D4, D5, D9–D12, D15 | implementat, testat | CDE-01, ATK-01, SEC-E01 |
| Detecție comportamentală pe profiluri (D16 operații/cereri AI, D17 conexiuni neobișnuite), profil pe tip de agent și pe proces, praguri configurabile | implementat, testat (D17 cu răspuns; D16 doar pe host) | BEH-01, `djenner-sec::profile` (host) |
| Incidente persistente (`serviciu/aparare/incidente`, lanț SHA-256, închideri păstrate, copie la corupere) | implementat, testat | INC-01..04, SEC-E02, PER-01 |
| Carantina (pauză reversibilă) cu expirare automată (10 min) și identitate verificată | implementat, testat | QUA-01..03 |
| Izolarea de rețea per proces, aplicată de kernel (conexiuni noi și cereri AI refuzate, conexiuni deschise închise, termen, eliberare) | implementat, testat | NISO-01, BEH-01 |
| Limitele de resurse aplicate de kernel (procesor, memorie, procese copil, conexiuni/min, cereri AI/min) | implementat, testat | LIM-01 |
| Modul fără model (AI dezactivat, detecția și răspunsul deterministe continuă) | implementat, testat | NOAI-01 |
| Analiza AI a incidentelor, threat intel, criminalistică, agenți de securitate (etapele D–F din ADR-0012) | **neimplementat** (proiectare) | — |
| Lanț cu cheie (HMAC) / martor extern al jurnalului | **neimplementat** | — |
| IOMMU (protecția față de DMA a unui driver compromis) | **neimplementat** | — |
| Hardware real, Proxmox | **netestat** | — |

Limitările cunoscute sunt în [GAP_ANALYSIS.md](GAP_ANALYSIS.md) și în CHANGELOG.md (v0.5).

| Document | Conținut |
|---|---|
| [ADR-0012](../adr/0012-cyber-defense-engine.md) | Decizia arhitecturală |
| [GAP_ANALYSIS.md](GAP_ANALYSIS.md) | Ce exista în v0.3.0, ce lipsea, probleme găsite la analiză |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Componente, diagrame, fluxuri de date, structura directoarelor |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Adversari, limite de încredere, atacuri asistate de AI |
| [API.md](API.md) | Interfețe: kernel ↔ servicii de securitate ↔ agenți AI, consola |
| [DETECTION_AND_RESPONSE.md](DETECTION_AND_RESPONSE.md) | Detectoare, scor de risc, scara de răspuns, politica |
| [AUDIT_AND_EVIDENCE.md](AUDIT_AND_EVIDENCE.md) | Protecția jurnalelor și a dovezilor, criminalistică |
| [TEST_PLAN.md](TEST_PLAN.md) | Testele necesare (T1, T3, scenarii de atac) |
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | Planul v0.5, dependențe, riscuri tehnice |

## Consola (v0.5)
`jurnal securitate [n]`, `verifica jurnal`, `sigiliu`, `aparare [auto da|nu | opreste |
porneste | prag <nume> <valoare> | prag implicit]`, `incidente`, `incident <ID|P<pornire>-<cheie>>
[inchide|fals]`, `carantina [PID]`, `elibereaza <PID>`, `izoleaza <PID> [minute]`,
`elibereaza retea <PID>`, `limiteaza <PID> …`, `restrictii`, `ai dezactiveaza|activeaza`.

Toate țintele simulatoarelor de atac (`atac_sondare`, `atac_incidente`, `agent_retea`) sunt în
laboratorul izolat al mașinii virtuale; niciun cod de atac nu vizează sisteme reale.
