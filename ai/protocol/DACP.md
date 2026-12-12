# DACP — Djenner Agent Communication Protocol (draft v0)

Protocolul prin care agenții AI comunică între ei și cu Planul de Control.
Este independent de transport: în același nod circulă peste IPC (`label` dedicat), pe host
(prototip) peste socket local, iar între noduri (viitor) peste mTLS/QUIC.

## Plic (envelope)

| Câmp | Tip | Descriere |
|---|---|---|
| `v` | u8 | Versiunea protocolului (0) |
| `id` | UUID | Identificator unic al mesajului |
| `corr` | UUID? | Mesajul la care se răspunde |
| `from` | AgentId | Emitentul (atestat de transport, nu declarat liber) |
| `to` | AgentId \| `"control"` \| topic | Destinatarul |
| `kind` | enum | `request`, `response`, `event`, `proposal`, `decision`, `error` |
| `intent` | string | Acțiunea semantică, de ex. `service.restart`, `memory.query` |
| `risk` | enum | `read`, `reversible`, `irreversible` (doar pentru `proposal`) |
| `cap` | CapRef? | Capabilitatea invocată (referință, nu secret) |
| `body` | object | Conținutul specific `intent`-ului |
| `ts` | u64 | Timp în ns |
| `explain_ro` | string | **Obligatoriu** pentru `proposal`, `decision` și `error`: ce se face și de ce, în română simplă, fără jargon |

## Limbajul agenților și transparența

Agenții pot negocia între ei codificări mai compacte pentru `body` (simboluri, vectori,
reprezentări învățate). Acest „limbaj emergent” rămâne totuși sub control:

* plicul de mai sus rămâne fix și versionat; doar `body` poate evolua;
* fiecare codificare negociată se înregistrează cu un identificator și o versiune, ca mesajele
  să poată fi decodate ulterior la audit;
* orice mesaj care duce la o **acțiune asupra sistemului** trece prin Planul de Control și
  trebuie să aibă `explain_ro`. Fără explicație, Planul de Control îl respinge;
* administratorul vede în timp real fluxul de explicații în română (consolă și dashboard).

Codificare: JSON în prototip (v0, pentru depanare ușoară în Python), apoi o codificare binară
compactă când DACP devine nativ (decizie amânată, ADR separat).

## Fluxul de administrare a sistemului

1. Agentul trimite `proposal` către `control` (cu `intent`, `risk`, `body`, justificare).
2. Planul de Control verifică dacă agentul deține capabilitatea și dacă politica permite acțiunea.
3. `risk = read` → execuție automată. `reversible` → automat dacă politica permite.
   `irreversible` → **aprobare umană obligatorie**.
4. `decision` (aprobat/respins + motiv) este trimisă agentului.
5. Execuția se face de Planul de Control, prin IPC către serviciu, nu de agent.
6. Fiecare pas se scrie în jurnalul de audit (append-only).

## Reguli
* Un agent nu poate acorda altuia mai multe drepturi decât are (`Rights::restrict`).
* Mesajele fără `from` atestat sunt respinse.
* Niciun secret (chei API, parole) nu circulă în `body`; se folosesc referințe la capabilități.
