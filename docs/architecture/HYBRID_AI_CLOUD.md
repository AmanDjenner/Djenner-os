# Cloud AI hibrid (arhitectură)

* Stare: **propus** (creat în v0.4). În v0.4 există doar interfețele (`djenner_abi::cluster`) și
  nodul local; nu există infrastructură distribuită.

## 1. Scop
Un sistem DJENNER poate folosi, pe lângă propriul CPU, resurse de calcul de pe alte noduri:
servere cu GPU partajate, alte calculatoare DJENNER, servere de inferență din laborator.
Agenții nu depind de un GPU local: dacă nu există accelerator, rulează pe CPU (local sau la
distanță), mai lent.

## 2. Concepte
| Concept | Ce descrie |
|---|---|
| **NodeDescriptor** | un nod: identitate, tip (local / la distanță), stare, CPU, memorie, backend-uri de calcul (`BackendInfo`), etichete, încredere |
| **ComputeBackend** (`BackendInfo`) | un backend: tip (CPU/GPU/NPU), unde rulează, stare (disponibil / indisponibil / neimplementat), verificat sau nu |
| **AgentPlacement** | unde rulează un agent și de ce (cerințe, nodul ales, motivul, alternativa CPU) |
| **ResourceManager** | registrul nodurilor, descoperire, plasare, eliminarea unui nod cu re-plasarea agenților |

## 3. Reguli
1. **Kernelul nu știe de noduri.** ResourceManager e un serviciu în spațiul utilizator; un nod
   nou sau dispărut nu cere modificări de kernel.
2. Un nod la distanță este **fără încredere** până la verificare (identitate, ulterior
   criptografică); un agent nu primește prin plasare mai multe drepturi decât mandatul lui.
3. Cerințele de plasare sunt preferințe, nu dependențe: „GPU preferat” cade pe CPU dacă nu
   există GPU; „GPU obligatoriu” e refuzat explicit, nu simulat.
4. Datele persistente ale agentului rămân pe nodul de origine (v0.4); migrarea memoriei între
   noduri este o etapă ulterioară, cu criptare.
5. Comunicarea între noduri va trece prin rețea cu autentificare reciprocă (de proiectat;
   nu există în v0.4). Serverul `llm` din laborator e modelat deja ca nod la distanță cu backend
   CPU, accesat prin HTTP local.

## 4. Fluxul de plasare (țintă)
```
agent nou ──cerințe (backend preferat, memorie, date locale)──► ResourceManager
   ├── noduri disponibile (NodeDescriptor + BackendInfo verificate)
   ├── filtrare: backend disponibil și verificat, memorie, încredere
   ├── preferință: local > laborator > partajat; GPU dacă e cerut și există; altfel CPU
   └── AgentPlacement{nod, backend, motiv în română}
eliminare nod ──► agenții plasați pe el sunt re-plasați (CPU) sau opriți cu raport
```

## 5. Etape
| Versiune | Ce |
|---|---|
| v0.4 | interfețele ABI, ResourceManager local (algoritm testat pe host), nodul local + nodul de inferență al laboratorului, comanda `noduri` |
| v0.6+ | protocol între noduri, autentificare, descoperire în rețea, servere GPU partajate, migrare |

## Stare la v0.4 (verificat)
* ABI: `djenner_abi::cluster` (`NodeDescriptor`, `AgentPlacement`, `place`) și
  `djenner_abi::compute` (`BackendInfo`, `AIRequest`, `AIResponse`) — teste pe host.
* `djenner_compute::cluster::ResourceManager`: registru, descoperire (`update`), plasare,
  eliminarea unui nod cu replasare — teste pe host; în sistem: CMP-03.
* Consola `noduri` construiește registrul din starea reală: nodul `local` (agenții) și nodul
  `llm` (inferență CPU la distanță, neîncrezător).
* Neimplementat: protocolul între noduri DJENNER, autentificarea nodurilor, servere GPU reale.
