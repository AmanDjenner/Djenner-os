# Recenzia ADR-urilor înainte de v0.5 (2026-12-13)

Cerința v0.5: ADR-0013, 0014 și 0015 au fost scrise în v0.4 de echipa de implementare; eticheta
„acceptată pentru implementare” **nu** a fost confirmată explicit de administrator. Le-am
verificat față de ADR-0001…0012, MASTER_ARCHITECTURE.md și codul publicat (commit `dc67b8e`).

## Rezumat
| ADR | Consistență | Probleme găsite | Propunere |
|---|---|---|---|
| 0012 CDE | consistent; v0.5 cere explicit fundația lui | stare „propusă” | administratorul a autorizat implementarea fundației în v0.5 → „acceptată (fundația)”; etapele D–F rămân propuse |
| 0013 stocare | consistent cu 0002/0008/0010 (driver în inelul 3, capabilitate `Device`) | **R1** contrazice parțial 0012 („jurnal ca serviciu în spațiul utilizator — respins”): jurnalul persistent e protejat de `stocare` | v0.5: lanțul e calculat de kernel (`secjournal`), `stocare` doar păstrează copia; limitarea rămasă e documentată (G5) |
| 0014 memoria agenților | consistent cu 0011 §7 (fără antrenare) | **R2** identitatea = numele mandatului: un mandat nou cu același nume moștenește memoria | păstrat (decizie explicită în ADR), dar **cere confirmarea administratorului**; Agent Registry (0016) afișează identitatea completă |
| 0015 calcul AI | consistent cu 0004/0011 | **R3** crate-ul e `core/compute`, nu `user/aicore` (notă adăugată în v0.4); **R4** ADR-ul nu interzicea agenților să ocolească serviciul `ai` (un agent cu domeniul „rețea” putea deschide TCP spre `llm:8080`) | R4 se repară în v0.5 (0016 §3): punctele de inferență sunt rezervate gateway-ului, impus de `retea` |

## Detalii
* **R1** — ADR-0013 §5 recunoaște limitarea. În v0.5 jurnalul de securitate e scris **doar de
  kernel** (ADR-0012 §2), cu lanțul calculat în kernel; `stocare` primește înregistrările deja
  înlănțuite. Un `stocare` compromis poate în continuare trunchia sau recalcula copia de pe disc
  (SHA-256 fără cheie); detectarea cere un martor extern (sigiliile pe serial) — vezi
  GAP_ANALYSIS G5 și propunerea P1 de mai jos.
* **R2** — comportament intenționat și testat (STO-05, PER-01), dar are efect de securitate:
  administratorul care refolosește un nume de mandat dă noului agent memoria celui vechi.
* **R4** — risc real: un agent putea folosi modelul fără evidența și limitele serviciului `ai`.

## Decizii care cer aprobarea administratorului (nu sunt implementate în v0.5)
* **P1 — sigilii nefalsificabile pentru capătul jurnalului (G5 complet)**: o cheie secretă a
  nodului (HMAC) pe care `stocare` nu o poate citi. Fără TPM, cheia ar trebui ținută pe discul
  de boot (citită de bootloader și dată kernelului). Asta înseamnă modificarea bootloaderului și
  scrierea pe partiția EFI → **necesită aprobare** (regula master). Alternativa: TPM 2.0 (v1.0,
  hardware real).
* **P2 — criptarea discului de date** (risc nou din v0.4): cere o cheie, deci aceeași problemă.
* **P3 — salvarea stării FPU/SSE în kernel** (model nativ, SIMD): ADR de kernel, neînceput.
* **P4 — identitatea criptografică a nodurilor** (v0.6): algoritm (ex. Ed25519), unde se
  păstrează cheia privată, cum se înrolează un nod. v0.5 definește doar formatul (`NodeIdentity`,
  „neverificat”).
