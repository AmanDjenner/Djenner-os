# ADR-0003: Bootloader UEFI propriu

* Stare: **acceptat** · Data: 2026-12-12

## Opțiuni
| Opțiune | Pentru | Contra |
|---|---|---|
| Bootloader propriu (Rust, `x86_64-unknown-uefi`) | Control total asupra `BootInfo`, fără formatul altui proiect, aliniat cu principiul independenței | ~1–2k linii de scris și testat |
| Limine / crate-ul `bootloader` | Rapid | Impun propriul protocol de boot și adaugă o dependență externă în lanțul de pornire |

## Decizie propusă
Bootloader propriu. Pentru apelurile UEFI se evaluează crate-ul `uefi`, care e doar un binding
peste specificația UEFI, nu un bootloader. Decizia finală despre această dependență se ia la
M1, după o comparație cu legarea manuală a celor ~10 protocoale necesare.

## Rezultat (M1)
Implementat fără crate-ul `uefi`: legăturile pentru cele ~10 protocoale necesare au ~250 de linii
(`boot/src/uefi.rs`), deci dependența nu se justifica. Cititorul ELF este crate separat,
testat pe host (`core/elf`).

## Contract
`djenner_abi::boot::BootInfo` (I1). Kernelul nu știe nimic despre UEFI.
