# Consola de administrare DJENNER (v0.2.1)

Consola rulează în firul kernelului. Niciun agent sau proces nu o poate apela, bloca sau
ocoli. Pornire în browser (doar local):

```powershell
docker compose up -d vm
# http://localhost:6080/vnc.html?autoconnect=1&resize=scale
```

La pornire rulează testele interne (42). Mandatele create de aceste teste apar în lista
`mandate`; ale dumneavoastră urmează după ele (numărul exact îl afișează `mandat nou`).

## Comenzi

### Sistem
| Comandă | Ce face |
|---|---|
| `ajutor` | lista comenzilor, pe secțiuni |
| `stare`, `memorie`, `taskuri`, `servicii`, `teste`, `ceas` | starea sistemului |
| `curata`, `repornire`, `oprire` | ecran, repornire, oprirea VM-ului |

### Procese
| Comandă | Ce face |
|---|---|
| `programe` | programele din imagine, grupate după cine le poate porni |
| `porneste <program>` | proces izolat în inelul 3, **fără nicio capabilitate** |
| `porneste <program> --mandat <ID>` | proces sub mandat, cu capabilitățile generate de kernel din mandat |
| `procese` | procesele care rulează (stare, memorie, mandat) |
| `proces <PID>` | detalii: stare (și motivul opririi), mandat, părinte, memorie, capabilități, procesor |
| `opreste proces <PID>` | oprește un proces; serviciile de sistem sunt protejate |
| `pauza proces <PID>` / `reia proces <PID>` | suspendă / reia un singur proces |

Politica de lansare: programele obișnuite (`hello`, `memtest`, `spin`, `attack_*`, …) pornesc
și fără mandat. Agenții (`agent_*`) pornesc **doar** sub mandat. Serviciile și programele
interne ale testelor nu pornesc din consolă. Un program necunoscut politicii este refuzat
implicit.

### Mandate și agenți
| Comandă | Ce face |
|---|---|
| `mandat nou` | asistent cu întrebări (Enter = valoarea implicită, `anuleaza` = renunțare) |
| `mandate` | lista mandatelor (stare, regim, procese, acțiuni, timp) |
| `mandat <ID>` | detaliile și permisiunile acordate, inclusiv capabilitățile generate |
| `domenii` | domeniile de acces, cuvintele-cheie și domeniile protejate |
| `urmareste <ID>` | activitatea mandatului în timp real, cu o linie de stare la 2 s (orice tastă: ieșire) |
| `cereri` | acțiunile ireversibile care așteaptă decizia dumneavoastră (regim standard) |
| `aproba <n>` / `respinge <n>` | decizia asupra cererii `n` (fără răspuns în 120 s → refuz automat) |
| `jurnal [n]` | ultimele `n` linii din jurnal (implicit 15) |
| `spune <PID> <mesaj>` | conversație cu un agent pornit din consolă (v0.2.2; vezi mai jos) |

### Oprire de urgență
| Comandă | Ce face |
|---|---|
| `pauza <ID>` | suspendă toate procesele mandatului și ale sub-mandatelor |
| `reia <ID>` | le reia |
| `opreste <ID>` | retrage toate capabilitățile mandatului, apoi oprește toate procesele lui (ireversibil) |
| `rollback <ID>` | **indisponibil**: nu există încă instantanee; răspunde explicit și nu modifică nimic |

Expirarea duratei oprește automat mandatul. Verificarea o face „paznicul” kernelului, chiar
dacă agentul nu mai face niciun syscall.

### Apărare (Cyber Defense Engine, v0.5)
| Comandă | Ce face |
|---|---|
| `carantina [PID]` / `elibereaza <PID>` | suspendă / reia un agent (reversibil); merge direct în kernel, și fără `aparare` |
| `aparare` | supravegherea kernelului (proces, reporniri, politica) și starea serviciului |
| `aparare auto da` / `aparare auto nu` | carantina automată la risc ridicat / doar recomandări (implicit) |
| `aparare opreste` / `aparare porneste` | oprește CDE (fără repornire automată) / îl pornește din nou |
| `incidente` | incidentele: risc, stare, subiect, detectoare, recomandare și dacă s-a aplicat |
| `incident <ID>` | faptele, dovezile (numerele din jurnalul de securitate), acțiunile |
| `incident <ID> inchide` / `incident <ID> fals` | închiderea: confirmat / fals pozitiv (păstrată în registrul persistent) |
| `incident P<pornire>-<cheie> [inchide\|fals]` | un incident al unei porniri anterioare, din registrul persistent |
| `aparare prag <nume> <valoare>` / `aparare prag implicit` | pragurile detecției comportamentale: `fereastra` (ms), `factor` (%), `operatii`, `conexiuni`, `ai`, `destinatii`, `ferestre`, `invatare` |
| `izoleaza <PID> [minute]` / `elibereaza retea <PID>` | izolarea de rețea a unui agent (kernelul refuză conexiunile noi și cererile AI, închide conexiunile deschise; procesul rulează); implicit 10 min |
| `limiteaza <PID> cpu\|memorie\|procese\|conexiuni\|ai <n> …` / `limiteaza <PID> sterge` | limite aplicate de kernel: procesor %, MiB, procese copil, conexiuni/min, cereri AI/min |
| `restrictii` | izolările de rețea și limitele active |
| `ai dezactiveaza` / `ai activeaza` | modul fără model: cererile AI refuzate explicit; detecția și răspunsul deterministe continuă |

`aparare` doar recomandă sau, dacă administratorul permite, pune în carantină (10 min, apoi
expiră) și izolează de rețea la conexiuni neobișnuite (D17). Oprirea unui
mandat rămâne comanda `opreste <ID>`; ea, `pauza` și carantina din consolă nu depind de
`aparare` (cererile către el au un termen de 2 s, ca un serviciu blocat să nu blocheze consola).

## Asistentul `mandat nou`
| Întrebare | Implicit | Note |
|---|---|---|
| Numele mandatului | `agent` | max. 32 de caractere |
| Descrierea sarcinii | — | |
| Regimul | `standard` | `standard` / `autonom` |
| Domeniul de acces | `lucru` | cuvinte-cheie separate prin virgulă (vezi `domenii`) |
| Domenii cu ireversibil pre-autorizat | niciunul | doar în regim autonom; trebuie incluse în domeniu |
| Limita de acțiuni | 100 | 1–100000 |
| Durata | 600 s | `600`, `10m`, `1h`; max. 24 h |
| Limita de memorie | 16 MiB | 1–128 MiB |
| Numărul maxim de procese | 2 | 1–16 |
| Delegare către sub-agenți | `nu` | `da` adaugă domeniul „alți agenți” |

Kernelul validează mandatul (domeniile protejate sunt refuzate, limitele trebuie să fie în
intervale, ireversibilul trebuie inclus în domeniu) și îi dă un identificator unic.
Capabilitățile generate pentru fiecare proces pornit sub mandat sunt:
1. directorul de servicii (conectarea e permisă doar la serviciile din domeniu);
2. fabrica de procese, doar cu delegare;
3. statisticile sistemului, doar cu domeniul „servicii”.

## Exemple

**Agent de durată, pauză, reluare, oprire:**
```text
djenner> mandat nou
  Numele mandatului [agent]: demo
  Descrierea sarcinii [...]: agent demonstrativ
  Regimul (standard / autonom) [standard]: autonom
  Domeniul de acces [lucru]: lucru
  Domenii unde acțiunile ireversibile sunt pre-autorizate [-]:
  Limita de acțiuni [100]: 200
  Durata mandatului [600s]: 10m
  Limita de memorie (MiB) [16]: 8
  Numărul maxim de procese [2]: 3
  Permiteți delegarea către sub-agenți? (da / nu) [nu]: da
  mandatul 15 a fost creat și validat de kernel
djenner> porneste agent_demo --mandat 15
djenner> urmareste 15        (orice tastă pentru ieșire)
djenner> pauza 15
djenner> procese             (agent_demo și agent_ajutor: suspendat)
djenner> reia 15
djenner> opreste 15          (2 procese terminate, capabilitățile retrase)
```
![Agent sub mandat, urmărit și suspendat](img/djenner-mandat.png)

**Regim standard: confirmarea acțiunilor ireversibile:**
```text
djenner> mandat nou          (regim standard, domeniu lucru, 4 procese, delegare da)
djenner> porneste agent_standard --mandat 16
  CERERE DE APROBARE #3 — ... vrea: oprirea procesului copil 52 „agent_spin” ...
djenner> aproba 3            (sub-agentul este oprit)
  CERERE DE APROBARE #4 — ...
djenner> respinge 4          (sub-agentul rămâne; agentul își continuă sarcina)
```
![Cereri de aprobare în regim standard](img/djenner-aprobare.png)

**Regim autonom:** `porneste agent_autonom --mandat <ID>`, cu un mandat autonom: domeniu
`lucru`, ireversibil pre-autorizat în `agenti`, memorie 4 MiB, delegare `da`.
- Agentul execută fără aprobări, inclusiv acțiunea ireversibilă pre-autorizată.
- Când kernelul îi refuză 8 MiB, încearcă mai puțin și lucrează cu 4 MiB.
- Când nu are acces la serviciul `monitor` și nu găsește alternativă, scrie un **raport de
  blocaj** în română (vezi `jurnal`).

## Conversația cu un agent: `spune`
Fiecare agent pornit cu `porneste … --mandat` primește un canal de conversație separat (doar
pentru primire). Consola păstrează capătul celălalt. `spune <PID> <mesaj>` trimite mesajul și
așteaptă răspunsul cel mult 5 s. Ambele apar în jurnal.

**Agenții de acum nu au model AI.** `agent_demo` recunoaște câteva întrebări fixe („ce faci”,
„stare”, „sub-agent”, „cine ești”, „salut”, „ajutor”), iar fiecare răspuns începe cu
`[programat]`. Un agent cu model de limbaj real este obiectivul v0.3.

Refuzuri: un sub-agent (fără canal), un proces oprit, un agent suspendat (refuz imediat) sau
un agent care nu răspunde în 5 s.

![Conversație cu agent_demo](img/djenner-spune.png)

## Rețea
| Comandă | Ce face |
|---|---|
| `retea` | starea serviciului: adresă (DHCP), poartă, DNS, contoare |
| `interfete` | placa de rețea (virtio-net, MAC, MSI-X) |
| `ip` | adresa IPv4 |
| `ping <adresă>` | 4 cereri ICMP (IP sau nume din laborator, ex. `ping llm`) |
| `dns <domeniu>` | rezolvare prin DNS-ul laboratorului (internetul nu se rezolvă) |
| `conexiuni` | conexiunile TCP deschise și procesele care le dețin |

## Agenți AI (model local)
| Comandă | Ce face |
|---|---|
| `ai` | starea serviciului AI și tabelul backend-urilor de calcul (CPU / GPU / NPU, starea reală) |
| `noduri` | nodurile de calcul (local, `llm`) și deciziile de plasare (cloud hibrid, pregătire) |
| `ai model <gazdă> <port>` | adresa serverului de model (doar din consolă) |
| `agent nou` | asistent: modelul → mandatul (implicit autonom, `lucru,retea`) → sarcina; pornește `agent_ai` |
| `agenti` | agenții care rulează, cu mandatul și regimul |
| `vorbeste <PID> <mesaj>` | conversație; răspunde modelul (`[model] …`); orice tastă anulează așteptarea |
| `istoric <PID>` | acțiunile executate efectiv, faptele verificate, ultimul raport |
| `conversatie <PID>` | conversația administrator ↔ agent |
| `inchide conversatie <PID>` | închide conversația și șterge contextul |

Flux complet: `agent nou` → `urmareste <ID>` → `vorbeste <PID> …` → `istoric <PID>` →
`jurnal` → `opreste <ID>`.

Fișierele unui agent (comenzi trimise cu `vorbeste <PID> …`, executate de runtime, nu de model):
`/fisiere`, `/citeste <fișier>`, `/scrie <fișier> <text>`, `/sterge <fișier>`,
`/partajeaza <fișier> <agent>`, `/retrage <fișier> <agent>`, `/citeste_partajat <agent> <fișier>`.

## Stocare persistentă (v0.4)
| Comandă | Ce face |
|---|---|
| `stocare` | discul, DJFS, contorul de porniri, starea lanțului jurnalului |
| `fisiere` | spațiile de stocare (sistem și agenți), cu numărul de fișiere și octeți |
| `fisiere <agent>` | fișierele unui agent (numele mandatului) și partajările lor |
| `jurnal disc [n]` | ultimele n înregistrări din jurnalul persistent (supraviețuiește repornirii) |
| `verifica stocare` | verifică toate sumele de control și lanțul SHA-256 al jurnalului |

Discul de date al mașinii interactive: `data/djenner-date.img` (64 MiB, creat la prima pornire,
formatat DJFS doar dacă e gol). Testele folosesc un disc nou la fiecare rulare.

![agent_ai cu model real](img/djenner-agent-ai.png)

## Ce apare pe ecran
În consola interactivă, mesajele obișnuite ale agenților merg doar în jurnal (și pe portul
serial), ca să nu acopere textul tastat. Le vedeți cu `jurnal` și `urmareste`, iar înaintea
promptului apare o notă cu numărul de mesaje noi. Pe ecran apar direct doar cererile de
aprobare, opririle de urgență și erorile.
