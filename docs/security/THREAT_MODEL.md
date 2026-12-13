# Modelul de amenințări și limitele de încredere (CDE)

## 1. Ce protejăm (active)
1. Integritatea kernelului și a mecanismelor de protecție (capabilități, mandate, oprire de urgență).
2. Integritatea și disponibilitatea jurnalului de securitate și a dovezilor.
3. Izolarea dintre agenți, servicii și administrator.
4. Resursele sistemului (CPU, memorie, rețea, model AI) față de epuizare.
5. Datele din rețeaua locală și accesul spre exterior (implicit inexistent).
6. Corectitudinea informației prezentate administratorului (rapoarte, explicații).

## 2. Limite de încredere

```
 ┌───────────── ÎNCREDERE DEPLINĂ (TCB) ─────────────┐
 │ bootloader · kernel (secjournal, contain, mandate)│
 │ consola de administrare (firul kernelului)        │
 └─────────────────────────┬─────────────────────────┘
          capabilități ────┼──── limită 1: syscall / capabilitate
 ┌──────────── ÎNCREDERE LIMITATĂ (servicii de sistem, inel 3) ────────────┐
 │ aparare · criminalistica · intel · log · monitor                        │
 │ retea (DMA fără IOMMU: limita e slabă — vezi R-DMA)                     │
 └─────────────────────────┬───────────────────────────────────────────────┘
          IPC + mandat ────┼──── limită 2: IPC (expeditor pus de kernel) + mandat
 ┌──────────── FĂRĂ ÎNCREDERE ─────────────────────────────────────────────┐
 │ agenți AI și sub-agenți · analiza (ieșirea modelului) · serviciul ai    │
 │ modelul de limbaj și containerul llm · datele din rețea · textul liber  │
 │ scris de procese în jurnal · indiciile DACP de la agenți                │
 └─────────────────────────────────────────────────────────────────────────┘
```

* `analiza` e un serviciu de sistem, dar **ieșirea lui e tratată ca nesigură**: provine dintr-un
  model care citește date controlate de atacator.
* Administratorul e de încredere; greșelile lui sunt limitate de domeniile protejate.

## 3. Adversari

| Id | Adversar | Capacitate presupusă |
|---|---|---|
| A1 | Agent AI compromis (injecție de prompt prin date din rețea/fișiere, model manipulat) | tot ce permite mandatul lui; syscall-uri arbitrare; texte arbitrare în jurnal |
| A2 | Agent malițios scris intenționat (ex. `agent_ostil`) | idem, plus sondare sistematică, inundare |
| A3 | Sub-agent care încearcă să depășească sub-mandatul sau să se dea drept părinte | DACP, IPC |
| A4 | Atac asistat de AI din interior: sondare adaptivă, „low-and-slow” sub praguri, imitarea comportamentului normal, explorarea automată a erorilor | A1 + viteză și adaptare |
| A5 | Atac asupra analizorului AI: texte în evenimente care conțin instrucțiuni pentru model | scrie date care ajung în pachetul de incident |
| A6 | Gazdă din rețeaua laboratorului (container compromis, inclusiv `llm`) | trafic arbitrar spre VM; răspunsuri false ale modelului |
| A7 | Serviciu de sistem compromis (`retea`, `ai`) | capabilitățile serviciului; `retea`: DMA |
| A8 | Epuizare: inundarea jurnalului/abonaților ca să „orbească” CDE | evenimente în masă |

## 4. Amenințări și atenuări (STRIDE pe componente)

| Amenințare | Componentă | Atenuare proiectată | Rest |
|---|---|---|---|
| Falsificarea liniilor de jurnal (G1) | log | jurnal structurat separat; texte neutralizate (`\n`, control, lungime); autor pus de kernel | jurnalul text vechi rămâne doar pentru oameni |
| Ștergerea urmelor | secjournal | niciun syscall de modificare; lanț de hash-uri; sigilii pe serial | DMA (R-DMA) |
| Orbirea CDE prin inundare (A8) | bus | livrare fără blocare + `Gap`; agregare pe sursă; limită de rată per PID → evenimentul „inundare” e el însuși un detector | pierderi de livrare (nu de jurnal) |
| CDE oprit / căzut | aparare | kernelul funcționează la fel; `sec-paznic` repornește `aparare`; consola arată „CDE inactiv” | fereastră fără detecție |
| CDE compromis folosește `Containment` abuziv | contain | ținte protejate refuzate; limită de rată; doar acțiuni reversibile fără dovadă „critică”; totul în jurnal; administratorul poate revoca `Containment` | DoS asupra agenților (nu asupra sistemului) |
| AI păcălit să ceară răspunsuri (A5) | analiza | AI fără capabilități; schemă; `risc_AI` nu coboară `risc_reguli`; acțiunile ireversibile nu pot fi declanșate de AI | alerte false |
| AI halucinează evenimente | analiza | validarea numerelor de eveniment citate; explicația marcată „text generat” | explicații imperfecte |
| Agentul se dă drept alt proces | IPC/DACP | expeditor pus de kernel (existent) | — |
| Escaladare prin delegare (A3) | mandate | `can_delegate` (existent, DACP-02) | — |
| Sondare a capabilităților (A2/A4) | detecție | detectorul „sondare” (rată de `InvalidHandle`/`Unsupported`/refuzuri) | sub prag + lent |
| Low-and-slow (A4) | detecție | ferestre lungi (oră), acumulare pe mandat, corelare în `intel` | limitat de memorie |
| Exfiltrare prin rețea | retea | lab intern fără internet (existent); listă de permisiuni pe PID; detector volum/destinații | canale ascunse (timing) |
| Otrăvirea IoC prin DACP | intel | IoC de la agenți = „neverificat”; nu declanșează răspuns | — |
| Model/llm compromis (A6) | ai | modelul nu are drepturi; răspunsurile sunt doar text validat | explicații false |
| Epuizarea modelului | ai | coadă cu buget în `analiza`; timp maxim; mod fără AI | analiză întârziată |
| R-DMA: driver de rețea compromis scrie în memoria kernelului | retea | sigiliile pe serial detectează rescrierea *după* sigiliu; IOMMU (după v0.5) | **risc rezidual ridicat** |

## 5. Atacuri asistate de AI — tratare specifică
* **Viteză**: un agent condus de model poate încerca sute de variante pe minut → detectoarele
  lucrează pe rate și pe diversitatea erorilor, nu pe evenimente izolate.
* **Adaptare la praguri**: praguri cu componentă aleatoare mică (jitter) și ferestre multiple;
  acumulare pe mandat (sub-agenții nu „resetează” scorul).
* **Imitație**: linia de bază per program + per mandat; abaterea de la profilul declarat în
  mandat (ex. un mandat fără rețea care încearcă `ServiceConnect("retea")`) e semnal puternic.
* **Injecție în analizor**: datele nesigure sunt delimitate și citate, instrucțiunile din ele nu
  au efect asupra acțiunilor (AI nu are acțiuni).
* **Exploatarea halucinațiilor proprii ale agentului**: semnalul `ModelClaimMismatch` (există
  euristic în `agent_ai`) devine eveniment de jurnal.

## 6. În afara domeniului (acum)
Atacuri fizice, firmware/SMM, canale laterale micro-arhitecturale (Spectre etc.), lanțul de
aprovizionare al compilatorului, rețele multi-nod (cloud).
