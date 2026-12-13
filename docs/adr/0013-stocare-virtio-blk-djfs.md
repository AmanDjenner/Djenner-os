# ADR-0013: Stocarea — driver virtio-blk în spațiul utilizator, sistemul de fișiere DJFS, jurnal persistent

* Stare: acceptată pentru implementare (v0.4, 2026-12-13)

## Context
Până la v0.3 totul se pierde la repornire: jurnalul, memoria agenților, conversațiile.
ADR-0012 cere un jurnal protejat, iar GAP_ANALYSIS G5 constată jurnalul volatil.

## Decizie
1. **Driverul virtio-blk** rulează în inelul 3, în serviciul `stocare`, ca `retea` (ADR-0010):
   capabilitate `Device` pentru placa PCI 1af4:1042 (modern) / 1001, interfața virtio 1.0, o
   coadă, cereri sincrone (antet, date, stare) pe pagini DMA proprii.
2. **DJFS** — sistem de fișiere propriu, în crate-ul `core/store` (no_std, testat pe host):
   * blocuri de 4 KiB; superbloc cu sumă de control; tabel fix de 256 de inoduri de 512 o;
     fișiere de până la 64 KiB direct + 2 MiB prin bloc indirect;
   * **spații de nume** (`sistem`, `agent/<nume>`) — calea completă e `spațiu/nume`; clientul
     nu poate alege spațiul;
   * **CRC-32 pe fiecare bloc** de date, pe inod și pe superbloc: datele corupte nu sunt
     returnate, ci raportate;
   * **copiere la scriere**: o scriere alocă blocuri noi și comută inodul la final; o întrerupere
     lasă versiunea veche sau pe cea nouă, nu un amestec;
   * harta blocurilor libere nu se stochează: se reconstruiește la montare din inoduri;
   * fișiere **doar-adăugare** (jurnalul): niciun client nu le poate rescrie sau șterge;
   * **partajare explicită**: proprietarul poate da drept de citire unui alt spațiu (max. 4);
     fiecare partajare și citire partajată se jurnalizează.
3. **Formatarea** se face automat doar dacă primii 64 KiB ai discului sunt zero (disc nou);
   un disc cu alt conținut nu e atins (regula „fără modificări ale partițiilor fără aprobare”).
4. **Identitatea pentru stocare**: kernelul, la pornirea unui agent sub mandat din consolă,
   trimite serviciului (expeditor 0) legătura `PID → agent/<numele mandatului>`. Agentul nu își
   poate alege spațiul. Sub-agenții delegați nu primesc spațiu în v0.4. Accesul la `stocare` cere
   domeniul „lucru” (spațiul de lucru) — mecanismul de mandate nu se schimbă.
5. **Jurnalul persistent**: un fir al kernelului (`jurnal-disc`) trimite la 2 s liniile noi
   către `stocare` (expeditor 0, fără blocare); `stocare` le adaugă în `sistem/jurnal` ca
   înregistrări cu **lanț SHA-256** (`seq`, timp, tip, text, hash-ul precedent). Formatul
   înregistrării e cel generic pe care îl va folosi `secjournal` (ADR-0012). Pierderile (inel
   depășit, coadă plină) sunt înregistrate explicit („goluri”). La montare lanțul e verificat.
6. **G1/G2**: textul scris de procese în jurnal e neutralizat (fără caractere de control/newline)
   și subsistemul e forțat la „Servicii”; liniile nu mai pot imita liniile kernelului.

## Limitări acceptate
* Fără jurnalizare a metadatelor (copierea la scriere acoperă cazul obișnuit); un singur disc;
  fără criptare la nivel de disc (v0.5+); DMA fără IOMMU (G6).
* Jurnalul persistent nu e încă `secjournal`: integritatea e garantată de serviciul `stocare`
  (inel 3), nu de kernel; un `stocare` compromis ar putea rescrie fișierul (detectabil prin
  lanț doar față de o copie externă — serialul).
