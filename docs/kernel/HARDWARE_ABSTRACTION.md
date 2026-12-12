# Abstracția hardware

## Niveluri
1. **arch** (`kernel/src/arch/x86_64`): tot ce e specific x86-64. Restul kernelului nu
   folosește direct instrucțiuni sau registre x86.
2. **Descoperirea hardware-ului**: ACPI (RSDP din `BootInfo` → MADT pentru APIC/CPU-uri,
   MCFG pentru PCIe), enumerare PCI(e) → listă `HardwareInfo` disponibilă driverelor.
3. **Driver Framework**: interfața `Driver` (`docs/INTERFACES.md`, I7).
4. **HAL de calcul pentru AI** (`hardware/`, user space): interfața `ComputeBackend` (I11).

## Drivere v0.1 (în kernel, minime)
| Driver | Motiv |
|---|---|
| Serial 16550 (COM1) | Loguri și teste automate în QEMU |
| Local APIC + timer | Preempție |
| Framebuffer GOP | Afișarea consolei de diagnostic |

## ComputeBackend
* `Cpu` — obligatoriu: detectează prin CPUID SSE4.2/AVX2/AVX-512/AMX și alege nucleele de calcul.
* `Cuda`, `Rocm`, `Npu` — opționale, încărcate doar dacă hardware-ul există. Niciun cod din
  sistem nu depinde de prezența lor.
* Notă realistă: accelerarea GPU pe un OS nou necesită drivere proprii sau specificații de la
  producător. Este planificată după v0.4, iar până atunci se poate prototipa pe host.
