# ADR-0004: AI în user space, kernel independent de AI

* Stare: acceptat · Data: 2026-12-12

## Decizie
Inferența, agenții și orchestratorul rulează ca task-uri izolate, în afara spațiului de adrese
al kernelului. AI-ul administrează sistemul doar prin Planul de Control (propuneri → politică →
aprobare → execuție → audit), cu explicații în română.

## Motivare
* Un agent blocat sau un model care consumă prea multă memorie nu poate opri sistemul.
* Un agent compromis are doar capabilitățile primite.
* Kernelul rămâne mic, predictibil și testabil fără modele.
* „AI-native” înseamnă că serviciile AI sunt componente de sistem de prim rang, cu interfețe,
  cote și audit dedicate, nu că AI-ul rulează în ring 0.

## Consecință pentru prototipare
Până la v0.4, agenții se prototipează în Python pe host/Docker, folosind DACP.
