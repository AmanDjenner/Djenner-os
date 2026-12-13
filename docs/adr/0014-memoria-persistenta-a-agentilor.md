# ADR-0014: Memoria persistentă a agenților (fundația Local Learning Engine)

* Stare: acceptată pentru implementare (v0.4, 2026-12-13)

## Decizie
1. Memoria unui agent `agent_ai` (episoade, fapte, conversația cu administratorul, ultimul
   raport) se salvează în spațiul lui de stocare, `agent/<numele mandatului>`, în fișiere text
   (`memorie/episoade`, `memorie/fapte`, `memorie/conversatie`, `memorie/raport`), cu formatul
   din `djenner_abi::learn` (o înregistrare pe linie, câmpuri separate și neutralizate).
2. La pornire, agentul își **recuperează contextul**: faptele intră în instrucțiunile modelului,
   episoadele anterioare (inclusiv eșecurile) sunt consultate înainte de a repeta o acțiune,
   iar conversația recentă e reluată.
3. **Separare**: fiecare agent are spațiul lui; identitatea e dată de kernel (ADR-0013 §4).
   Doi agenți cu același nume de mandat sunt, intenționat, aceeași identitate.
4. **Schimb controlat**: un fișier se partajează doar la cererea administratorului
   (`/partajeaza <fișier> <agent>` pe canalul de conversație) și doar pentru citire; destinatarul
   îl citește cu `/citeste_partajat <agent> <fișier>`; ambele apar în jurnal.
5. **Nu este antrenare neuronală**: modelul rămâne neschimbat; „învățarea” înseamnă fapte și
   episoade păstrate și folosite ca context.
6. Limite: 200 de episoade, 100 de fapte, 40 de replici; cele mai vechi se elimină.
