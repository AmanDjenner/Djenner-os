# ADR-0011: Serviciul AI, runtime-ul de agent, memoria agentului și DACP

* Stare: acceptată (v0.3, 2026-12-12)
* Completează: ADR-0004 (AI în spațiul utilizator), ADR-0007 (Mod Autonom), ADR-0010 (rețea)

## Context
v0.3 cere ca DJENNER să vorbească cu un model de limbaj real, local (llama.cpp pe gazdă), și ca
un agent să primească o sarcină în română și să o execute autonom, doar prin mecanismele
autorizate de mandat. Modelul poate propune, dar nu poate executa nimic singur.

## Decizii
1. **Patru componente separate:**

   | Componentă | Unde | Rol |
   |---|---|---|
   | Modelul | llama.cpp pe gazdă (container `llm`) | generează text; nu are acces la DJENNER |
   | Serviciul `ai` | proces-serviciu în inelul 3 | singurul care vorbește HTTP cu modelul; păstrează conversațiile, separate pe proces |
   | Runtime-ul de agent (`agent_ai`) | proces sub mandat | memoria agentului, planul, motorul de execuție |
   | Serviciile sistemului | kernel + `retea`, `log`, `monitor` | execută acțiunile, după verificarea kernelului |

2. **Serviciul `ai`** aparține domeniului „rețea”: doar agenții cu acest domeniu în mandat pot
   vorbi cu modelul (verificat de kernel la `ServiceConnect`). Conversațiile sunt identificate
   prin (PID pus de kernel, număr de conversație): un agent nu poate citi sau continua
   conversația altuia. Contextul trimis modelului e limitat (ultimele mesaje, cel mult ~6000 de
   caractere). Adresa modelului poate fi schimbată doar din consolă (mesaj al kernelului,
   expeditor 0), nu de agenți. Modelul se schimbă din `DJENNER_MODEL` al serviciului `llm`,
   fără nicio modificare a kernelului.
3. **Protocolul HTTP:** cererile merg la `POST /v1/chat/completions` (API compatibil OpenAI),
   cu `Connection: close`, peste TCP-ul serviciului `retea`. Răspunsul e validat: status 200,
   cel mult 64 KiB, JSON analizat cu `serde_json`, conținut UTF-8. La depășirea termenului
   (120 s), la conexiune refuzată sau la răspuns incomplet, serviciul răspunde cu o eroare
   explicită în română și nu se oprește.
4. **Acțiunile agentului sunt un vocabular închis** (`djenner_abi::ai::ACTIONS`). Pentru pașii
   sarcinii, modelul e obligat, printr-o schemă JSON aplicată de llama.cpp
   (`response_format.json_schema`), să aleagă una dintre aceste acțiuni. Runtime-ul execută
   acțiunea prin syscall-uri și IPC, iar kernelul o verifică față de mandat. Rezultatul real
   (reușită sau codul de eroare al kernelului) e trimis înapoi modelului, care decide pasul
   următor: verificare, reîncercare sau o alternativă.
5. **Ce a propus modelul și ce s-a executat se păstrează separat** în memoria agentului și în
   raport. Raportul final enumeră acțiunile executate efectiv, cu rezultatul kernelului, și le
   distinge de textul generat de model.
6. **Regimurile ADR-0007 rămân în kernel:** în regim standard, o acțiune ireversibilă (oprirea
   unui sub-agent) așteaptă `aproba` / `respinge`; în regim autonom, se execută doar dacă e
   pre-autorizată. Modelul nu poate modifica mandatul și nu poate crea capabilități: nu există
   nicio acțiune în vocabular și niciun syscall pentru asta.
7. **Memoria agentului (fundația „Local Learning Engine”)**: înregistrări episodice (sarcină,
   acțiune, rezultat) și fapte semantice (cheie → valoare), cu formatele în
   `djenner_abi::learn`. În v0.3 trăiesc doar în procesul agentului și se pierd la oprirea
   lui. **Nu există învățare neuronală**: modelul nu e antrenat și nici ajustat.
8. **DACP (DJENNER Agent Communication Protocol)**: mesaje binare independente de limba
   modelului (`djenner_abi::dacp`): `DISCOVER`, `TASK`, `RESULT`, `COLLAB`, `DELEGATE`.
   Identitatea expeditorului e PID-ul pus de kernel. Delegarea trece prin `ProcessCreate`, unde
   kernelul garantează că sub-mandatul nu depășește mandatul părintelui. În v0.3, protocolul
   e definit, testat ca format și folosit între `agent_ai` și sub-agentul lui; descoperirea
   între agenți fără legătură părinte–copil nu e implementată.

## Consecințe
* Un model mic, pe procesor, răspunde în aproximativ 5–30 s, iar serviciul `ai` deservește o
  cerere odată (un singur fir). Agenții care așteaptă sunt blocați, nu și restul sistemului.
* Răspunsurile în flux (streaming) nu sunt încă transmise prin IPC: serviciul cere răspunsul
  complet. Backendul le suportă, iar extensia e pe ROADMAP.
* Conversațiile nu sunt persistente: nu există încă stocare (v0.4).
