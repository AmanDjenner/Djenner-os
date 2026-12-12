# boot — djenner-boot

Bootloader UEFI propriu (target `x86_64-unknown-uefi`). Încarcă `kernel.elf`, construiește `BootInfo` (`core/abi/src/boot.rs`) și predă controlul. Stare: **M1 parțial**. Pornește în QEMU, afișează sistemul și validează harta memoriei. Lipsesc încărcarea kernelului și predarea controlului.

![DJENNER boot](../docs/img/djenner-boot.png)

Rulare: `docker compose run --rm dev bash scripts/qemu-screenshot.sh` Decizie: docs/adr/0003.
