# boot — djenner-boot

Bootloader UEFI propriu (target `x86_64-unknown-uefi`). Încarcă `kernel.elf`, construiește `BootInfo` (`core/abi/src/boot.rs`) și predă controlul. Stare: **M1 gata**. Citește `\djenner\kernel.elf` de pe partiția EFI, îl încarcă (W^X), construiește tabelele de pagini, apelează `ExitBootServices` și predă `BootInfo` kernelului.

![DJENNER boot](../docs/img/djenner-boot.png)

Rulare: `docker compose run --rm dev bash scripts/qemu-screenshot.sh` Decizie: docs/adr/0003.
