# Protecția jurnalelor și a dovezilor; criminalistica (proiectare)

## 1. Două jurnale, roluri separate
| Jurnal | Conținut | Scris de | Integritate | Rol |
|---|---|---|---|---|
| Jurnalul kernelului (existent) | linii text | kernel + procese (`Syscall::Log`) | niciuna | diagnostic pentru oameni |
| **Jurnalul de securitate** (nou) | `SecRecord` structurate | **doar kernelul** (constatările serviciilor trec prin `SecAppend`, autor pus de kernel) | lanț SHA-256, sigilii | sursa de adevăr pentru CDE și criminalistică |

Corecții pentru jurnalul text (G1, G2), în aceeași etapă: caracterele de control și `\n` din
textul proceselor devin `␤`/`?`; subsistemul proceselor e forțat la `Services`; nivelul
`Error` rămâne permis, dar linia poartă mereu `[nume#pid]`.

## 2. Garanții ale jurnalului de securitate
1. **Doar adăugare**: nu există syscall de modificare/ștergere; `Rights::APPEND` ≠ `WRITE`.
2. **Autor nefalsificabil**: `source` și `pid` sunt puse de kernel.
3. **Lanț de hash-uri**: `hash_n = SHA256(hash_{n-1} ‖ înregistrare_n fără hash)`; primul
   `hash_0 = SHA256("DJENNER-SEC" ‖ id pornire ‖ timp)`.
4. **Sigilii (checkpoint)**: la fiecare 256 de înregistrări și la fiecare 60 s, kernelul scrie
   pe serial `SIGILIU seq=… hash=…` (martor extern: fișierul serial de pe gazdă) și emite
   `Checkpoint`. În v0.4+ sigiliile se scriu și pe disc.
5. **Fără pierderi tăcute**: capacitatea în memorie e fixă (ex. 8192 înregistrări × 160 o =
   1,25 MiB); la umplere, cele mai vechi sunt **scrise pe disc** (v0.4+) sau, fără disc,
   rezumate într-un `Gap` cu intervalul și hash-ul ultimei eliminate — lanțul rămâne verificabil
   de la ultimul sigiliu.
6. **Disponibilitate**: emiterea nu blochează niciodată (nici kernelul, nici procesul); abonații
   lenți pierd livrări (`Gap`), nu înregistrări.
7. **Separarea de agenți**: `AuditLog` nu poate intra într-un mandat (domeniu protejat,
   ADR-0007); `ProcessCreate` refuză transferul lui spre procese cu mandat.

Limită (R-DMA): un driver cu DMA poate rescrie memoria kernelului. Sigiliile emise deja pe
serial permit **detectarea** rescrierii (lanțul nu mai corespunde), nu prevenirea. Prevenirea
cere IOMMU.

## 3. Dovezi
* **Pachet de dovezi** (`criminalistica::SEAL`): interval de înregistrări, hash-ul de început și
  de sfârșit, sigiliul cel mai apropiat, instantanee `ProcInspect` ale subiecților, IoC-uri,
  explicația AI (marcată ca text generat), cine a cerut sigilarea și când.
* **Păstrare**: înregistrările dintr-un pachet sigilat nu sunt eliminate din memorie cât timp
  pachetul e „reținut” (până la scrierea pe disc în v0.4+). Pachetele sunt doar citire.
* **Verificare**: `verifica jurnal` recalculează lanțul și îl compară cu sigiliile; raportul
  indică prima înregistrare invalidă.

## 4. Reconstrucția incidentelor
`criminalistica::TIMELINE` produce, pentru un PID sau mandat:
1. originea: cine l-a pornit (consola / părinte), cu ce mandat, ce capabilități;
2. arborele de sub-agenți și sub-mandatele lor;
3. secvența de decizii ale kernelului (permis / refuzat, cu motiv);
4. activitatea de rețea (destinații, volume);
5. răspunsurile CDE și ale administratorului;
6. starea finală (oprit, eliberat, în carantină).

Raportul în română separă **fapte din jurnal** (cu numere de înregistrare) de **interpretare**
(reguli) și de **text generat de model**.
