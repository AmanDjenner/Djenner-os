# ADR-0007: Modul autonom al agenților, bazat pe mandate

* Stare: acceptat · Data: 2026-12-12

## Context
Administratorul vrea un regim în care agentul primește o sarcină și o duce la capăt singur: fără
aprobări intermediare, cu planificare proprie, instalări, modificări de fișiere, lucru cu alți
agenți și reîncercări. Condiția pusă de la început: autonomia nu înseamnă acces nelimitat.
Administratorul definește domeniul de acces, iar sistemul păstrează jurnalul și oprirea de urgență.

Arhitectura de până acum cerea aprobare umană pentru orice acțiune ireversibilă
(ADR-0004, Planul de Control), ceea ce face imposibilă o execuție autonomă de durată.

## Decizie
1. Două regimuri, **Standard** și **Autonom**, definite în `core/abi/src/mandate.rs`.
2. Aprobarea umană se mută de la fiecare pas la **mandat**: sarcină, regim, domeniu de acces,
   domenii cu ireversibil pre-autorizat și limite. În regim autonom, acțiunile din mandat se
   execută fără întrebări, iar cele din afara lui sunt refuzate imediat. Agentul nu așteaptă
   un om; caută altă cale sau raportează un blocaj.
3. **Domenii protejate**, nedelegabile: kernel/boot/firmware, discuri, politici și mandate,
   audit, oprire de urgență.
4. Mandatul se aplică prin **capabilități**, deci de kernel, nu prin bunăvoința agentului.
5. Delegarea către sub-agenți doar reduce mandatul.
6. Jurnal append-only cu explicații în română și oprire de urgență pe trei niveluri:
   pauză, oprire cu revocare, revenire.

## Denumire
Numele folosit este „Mod Autonom”, nu „Unrestricted”. Regimul are, prin definiție, un domeniu
de acces și o oprire de urgență. Un nume care promite „fără restricții” i-ar induce în eroare
pe utilizatori și pe auditori.

## Consecințe
* Necesită în kernel revocarea capabilităților și gruparea task-urilor (v0.2).
* ADR-0004 rămâne valabil: AI-ul rămâne în user space și trece prin Planul de Control. Se schimbă
  doar momentul aprobării umane, care trece de la pas la mandat.
* Riscul rezidual: o greșeală a agentului în interiorul mandatului. Se atenuează prin mandate
  mici, instantanee înaintea modificărilor, limite și oprire automată la comportament anormal.
