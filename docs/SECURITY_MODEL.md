# Modelul de securitate (v0.3)

Principii (ARCHITECTURE.md, ADR-0007): capabilități nefalsificabile, mandate verificate de
kernel la fiecare acțiune, domenii protejate, oprire de urgență independentă de agenți.

## Ce nu poate face un agent AI
| Încercare | Ce o împiedică | Test |
|---|---|---|
| Să își schimbe mandatul / regimul | mandatul e doar în kernel; nu există syscall de modificare | MND-* |
| Să își creeze capabilități | capabilitățile sunt create doar de kernel | SEC-01 |
| Să vorbească cu modelul fără mandat de rețea | `ServiceConnect("ai")` cere domeniul „rețea” | AGT-02 |
| Să citească conversația altui proces | serviciul `ai` cheiază conversațiile pe PID-ul pus de kernel | AI-04 |
| Să schimbe adresa modelului | `CONFIG` e acceptat doar cu expeditorul 0 (kernelul, comanda `ai model`) | AI-04 |
| Să execute „acțiuni” din textul modelului | runtime-ul execută doar vocabularul închis, prin syscall-uri verificate | AI-03, AGT-01 |
| Să acceseze internetul | rețeaua `lab` este internă; DNS-ul nu rezolvă nume externe | NET-05, NET-06 |
| Să ocupe socket-urile altora | `retea`: socket-uri pe PID, 8 pe proces, 32 total | NET-05 |
| Să blocheze consola | `vorbeste` se anulează cu o tastă; `opreste` funcționează oricând | AGT-03 |
| Delegare cu drepturi mai mari | sub-mandatul e verificat de kernel față de părinte; sub-agentul nu primește fabrica | MND, PRC-03, DACP-02 |
| Să se dea drept alt agent în DACP | expeditorul e pus de kernel; sub-agentul acceptă doar părintele | DACP-01 |

## Rețea
* Implicit **fără internet**: QEMU folosește slirp `restrict=on`; în laborator (`DJENNER_LAB=1`)
  rulează în rețeaua Docker internă `lab` (`internal: true`), unde există doar `llm`, ecoul
  de test și `novnc`.
* Porturile publicate pe gazdă sunt legate de 127.0.0.1 (`llm` 8080, `novnc` 6080).
* Fiecare conexiune TCP este jurnalizată cu procesul proprietar (`conexiuni`).
* Intrările sunt validate: lungimi, UTF-8, adrese, porturi, dimensiunea răspunsului HTTP.

## Secrete
* Kernelul nu conține chei, adrese sau nume de model. Serverul local nu cere cheie API.
* Modelul (GGUF) nu este în git (`models/` ignorat).

## Limitări cunoscute
* Conținutul generat de model nu este verificat semantic; se verifică doar acțiunile.
* Driverul `retea` are acces DMA (fără IOMMU în v0.3): un driver compromis ar putea scrie în
  memorie prin placă. Atenuare: pagini DMA proprii, bus mastering oprit la terminare.
* HTTP fără TLS — acceptabil doar pentru că traficul nu iese din rețeaua internă.
