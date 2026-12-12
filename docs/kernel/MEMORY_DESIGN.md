# Proiectarea managerului de memorie

## Spațiul de adrese virtual (x86-64, paginare pe 4 niveluri)

| Interval | Conținut |
|---|---|
| `0x0000_0000_0000_1000` – `0x0000_7FFF_FFFF_FFFF` | User space (per task, v0.2) |
| `0xFFFF_8000_0000_0000` + N | Toată memoria fizică (`BootInfo.physical_memory_offset`) |
| `0xFFFF_C000_0000_0000` | Heap kernel (crește la cerere) |
| `0xFFFF_FFFF_8000_0000` | Imaginea kernelului (text, rodata, data, bss) |

Pagina 0 nu este mapată niciodată, pentru ca dereferențierea pointerilor nuli să genereze #PF.

## Alocatorul de cadre fizice (PMM)
* Sursa: regiunile `Usable` din harta memoriei, prin `MemoryRegion::whole_pages()`.
* v0.1: **bitmap**, un bit per cadru de 4 KiB (pentru 4 GiB de RAM, bitmap-ul ocupă 128 KiB și
  e plasat în prima regiune liberă suficient de mare). Simplu, ușor de verificat și fără
  fragmentare de metadate.
* Ulterior: alocator buddy pentru blocuri contigue mari (buffere DMA, tensori AI).
* Regiunile `BootloaderReclaimable` se eliberează după ce kernelul nu mai folosește `BootInfo`.

## Paginare (VMM)
* `AddressSpace` încapsulează un PML4. Kernelul e mapat identic în toate spațiile (partea superioară).
* Flaguri: `PRESENT`, `WRITABLE`, `USER`, `NO_EXECUTE` (NX activ: W^X obligatoriu).
* Invalidarea TLB: `invlpg` local; shootdown între CPU-uri când apare SMP.

## Heap kernel
Alocator „linked list” peste pagini mapate la cerere, folosit pentru `alloc` (`Box`, `Vec`).
Se va înlocui cu un alocator slab per mărime dacă măsurătorile o cer.

## Memorie pentru AI (proiect)
Modelele mari cer regiuni contigue și pagini mari (2 MiB). Capabilitatea `Memory` va permite
maparea regiunilor mari, partajate între AI Runtime și clienți, fără copiere (zero-copy).

## Teste: MEM-01, MEM-02, MEM-03 (vezi `docs/TESTING.md`).
