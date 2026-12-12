# Autonomia agenților: Mod Standard și Mod Autonom

Autonomia agenților este o caracteristică fundamentală a DJENNER OS. Un agent primește o sarcină și
decide singur cum o execută. Autonomia **nu** înseamnă acces nelimitat: administratorul stabilește
domeniul de acces, sistemul jurnalizează fiecare acțiune, iar oprirea de urgență funcționează
întotdeauna.

Decizia: [ADR-0007](adr/0007-mod-autonom.md). Interfața: `core/abi/src/mandate.rs` (I12).

## Ideea centrală: aprobarea se mută de la fiecare pas la mandat

Administratorul **nu** aprobă pașii unul câte unul. Aprobă o singură dată un **mandat**:

| Câmp | Ce stabilește | Exemplu |
|---|---|---|
| Sarcina | Ce trebuie obținut | „instalează și configurează serviciul de inferență” |
| Regim | `Standard` sau `Autonom` | Autonom |
| Domeniu de acces | Domeniile în care agentul poate acționa | spațiu de lucru, instalare componente, servicii |
| Ireversibil pre-autorizat | Unde, în regim autonom, poate face acțiuni ireversibile | doar în spațiul de lucru |
| Limite | Număr maxim de acțiuni, durată maximă (ulterior: CPU, RAM, disc, rețea) | 500 de acțiuni, 2 ore |

În interiorul mandatului, agentul autonom acționează fără să mai întrebe. Ce iese din mandat este
refuzat automat, cu explicație. Agentul caută altă cale sau raportează un blocaj real.

## Cele două regimuri

| | Mod Standard | Mod Autonom |
|---|---|---|
| Citire, modificare reversibilă (în domeniu) | execută | execută |
| Acțiune ireversibilă, domeniu pre-autorizat | cere confirmarea omului | **execută** |
| Acțiune ireversibilă, domeniu nepre-autorizat | cere confirmarea omului | refuzată (`NotPreauthorized`) — fără a aștepta un om |
| Acțiune în afara domeniului de acces | refuzată | refuzată |
| Domeniu protejat | refuzată | refuzată |
| Planificare, reîncercări, corectarea erorilor | — | singur, în limitele mandatului |
| Lucru cu alți agenți | prin DACP | prin DACP; poate delega **sub-mandate** |

Ce poate face agentul autonom, în limitele mandatului: își planifică pașii, execută comenzi,
instalează și configurează componente și servicii, creează, modifică și șterge fișiere, comunică
cu alți agenți, tratează erorile și reîncearcă. Lucrează până termină sarcina sau până dă de un
blocaj real.

## Domenii

Domenii delegabile (`Domain`): spațiu de lucru, fișiere de sistem, instalare componente,
servicii, rețea locală, internet, publicare în internet, alți agenți, secrete și chei.
Domeniile sensibile (internet, publicare, secrete, fișiere de sistem) nu sunt incluse implicit.
Administratorul le adaugă explicit, numai când sarcina o cere.

**Domenii protejate**, pe care niciun mandat nu le poate include (`Refusal::Protected`):

* kernel, bootloader, firmware;
* discuri și partiții;
* politici de securitate și mandate, **inclusiv propriul mandat**;
* jurnalul de audit;
* oprirea de urgență.

Le modifică doar administratorul, direct. Motivul: un agent care își poate lărgi mandatul,
șterge urmele sau dezactiva oprirea nu mai are, de fapt, niciun mandat.

## Garanții (verificate de kernel, nu doar de agent)

1. **Mandat = capabilități.** La acordare, Planul de Control dă task-urilor agentului doar
   capabilitățile care corespund domeniului (`Rights::restrict`). Chiar dacă agentul ignoră
   `Mandate::decide`, kernelul refuză orice resursă pentru care nu există capabilitate.
2. **Delegarea doar reduce** (`Mandate::can_delegate`). Un sub-mandat poate fi doar mai mic
   decât al celui care îl dă: același regim sau unul mai restrictiv, un domeniu inclus, limite
   cel mult egale cu ce a rămas.
3. **Jurnal complet.** Fiecare acțiune se scrie în jurnalul de audit append-only: propunerea,
   decizia, rezultatul și explicația în română (`explain_ro`, obligatoriu în DACP). În regim
   autonom nu se cere aprobare, dar explicația rămâne obligatorie. Administratorul poate urmări
   totul în timp real în dashboard.
4. **Oprire de urgență** pe trei niveluri, declanșată de administrator (dashboard, consolă) sau
   automat (depășirea limitelor, un ritm anormal de refuzuri):
   * **pauză**: task-urile mandatului sunt înghețate și se pot relua;
   * **oprire**: task-urile sunt terminate, iar capabilitățile mandatului sunt revocate în kernel;
   * **revenire**: se aplică instantaneele luate înaintea acțiunilor reversibile.
   Agentul nu deține capabilitatea oprirea de urgență, deci nu o poate bloca.

   **Stare în v0.2.1:** pauza (`pauza <n>`, reluare cu `reia <n>`) și oprirea (`opreste <n>`)
   funcționează în kernel și sunt testate (MND-K2, ADM-01, MND-C3, MND-C4). Expirarea duratei
   e verificată de paznicul kernelului, chiar și pentru agenți fără syscall-uri (MND-C5).
   În regim standard, acțiunile ireversibile așteaptă `aproba` / `respinge` din consolă
   (MND-STD). **Revenirea nu este implementată:** nu există încă instantanee, iar
   `rollback <n>` răspunde explicit că operația este indisponibilă și nu modifică nimic.
5. **Reversibilitatea înaintea vitezei.** Când e posibil, Planul de Control ia un instantaneu
   înaintea unei modificări, ca acțiunea să rămână reversibilă.

## Raportul de blocaj

Când agentul nu poate continua (refuz, eroare repetată, resursă lipsă), se oprește și trimite un
raport în română. Raportul spune ce a încercat, ce l-a oprit, ce extindere de mandat ar rezolva
problema și ce riscuri ar aduce. Extinderea o acordă doar administratorul.

## Ce trebuie construit (pe etape)

| Componentă | Unde | Etapă |
|---|---|---|
| Interfața mandatului și logica de decizie, cu teste | `core/abi/src/mandate.rs` | **gata (v0.1)** |
| Revocarea capabilităților (arbore de derivare) și oprirea unui grup de task-uri | kernel | **gata (v0.2)** — CAP-01, MND-K2 |
| Mandatul aplicat de kernel: domeniu, acțiuni, durată, memorie, procese, delegare | kernel (`mandate.rs`, `syscall.rs`) | **gata (v0.2)** — MND-K1, MND-K3 |
| Cote RAM per grup (gata în v0.2); cote CPU | kernel (scheduler, mm) | CPU: v0.3 |
| Fluxul de aprobare umană (`AskHuman`) în consolă | kernel + consolă | **gata (v0.2.1)** — MND-STD |
| Mandate create și agenți porniți din consolă | consolă (`docs/CONSOLE.md`) | **gata (v0.2.1)** |
| Aprobarea din dashboard / Planul de Control | Plan de Control | v0.5 |
| Prototip de Plan de Control în Python pe host, care folosește aceleași reguli | pista L | v0.2–v0.3 |
| Jurnal de audit persistent, instantanee/revenire | servicii | v0.3–v0.5 |
| Plan de Control nativ, mandate în dashboard, butonul de oprire de urgență | v0.5 | v0.5 |
