# ADR-0010: Rețeaua — driver virtio-net în spațiul utilizator, stiva smoltcp, laborator izolat

* Stare: acceptată (v0.3, 2026-12-12)
* Completează: ADR-0002 (microkernel cu capabilități), ADR-0008 (spațiul utilizator)

## Context
v0.3 cere rețea (virtio-net, Ethernet, ARP, IPv4, ICMP, UDP, TCP, DHCP, DNS), cu stiva într-un
serviciu din spațiul utilizator și driverul în spiritul microkernelului. Kernelul nu avea PCI,
nu dădea proceselor acces la dispozitive și nu livra întreruperile dispozitivelor.

## Decizii
1. **Kernelul enumeră PCI** (porturile 0xCF8/0xCFC, magistrala 0) și **nu are drivere de
   dispozitiv**. Pentru un dispozitiv cunoscut creează o capabilitate `Device` (tip nou de
   obiect), dată doar procesului-serviciu care îl deservește.
2. **Driverul virtio-net rulează în serviciul `retea`** (proces în inelul 3), împreună cu stiva
   de rețea. Le-am pus în același proces ca să nu existe un drum IPC pentru fiecare cadru;
   separarea în două procese rămâne posibilă fără schimbarea ABI-ului.
3. **ABI pentru drivere** (doar cu capabilitatea `Device`):
   * `DeviceInfo` (0x70): identificarea, BAR-urile și dimensiunile lor;
   * `DeviceConfigRead` (0x71): citirea spațiului de configurare PCI. Scrierea nu e permisă,
     iar kernelul activează el însuși accesul la memorie și bus-mastering-ul;
   * `DeviceMap` (0x72): mapează un BAR de memorie în procesul driverului, necacheat. Paginile
     sunt marcate „dispozitiv”, ca să nu fie eliberate niciodată în alocatorul de cadre;
   * `DmaAlloc` (0x73): o pagină fizică pentru DMA, întoarsă cu adresa ei fizică și scăzută
     din cota de memorie a procesului.
4. **Întreruperile ajung ca mesaje IPC.** Kernelul programează MSI-X (fără IOAPIC/ACPI) către
   un vector propriu dispozitivului. Rutina de întrerupere doar notează evenimentul și
   trezește firul kernelului „livrare-irq”, care trimite un mesaj `label::IRQ` pe canalul de
   ascultare al serviciului. Serviciul primește astfel cereri și întreruperi pe același canal.
5. **Primire cu termen** (`recv_flags::TIMEOUT`, termenul în ns în al 6-lea argument): stiva
   are nevoie de temporizatoare (retransmisii TCP, DHCP) fără să ocupe procesorul.
6. **Stiva: smoltcp** (bibliotecă Rust matură, `no_std`). Nu reimplementăm protocoalele.
7. **Laborator izolat:** QEMU folosește rețeaua „user” (slirp) cu `restrict=on`. Mașina
   virtuală nu poate ieși în internet și nu poate ajunge la gazdă. Singura excepție este o
   redirecționare explicită (`guestfwd`) de la `10.0.2.100:8080` către serviciul `llm` din
   rețeaua internă Docker. Niciun port al VM-ului nu e publicat.
8. **Mandatele:** serviciul `retea` aparține domeniului „rețea”. Doar agenții cu acest domeniu
   se pot conecta la el, iar fiecare conexiune e asociată, de serviciu, cu PID-ul pus de kernel
   în antetul mesajului: un agent nu poate folosi socket-ul altuia. Domeniul „internet”
   rămâne separat, iar în laborator ieșirea în internet e oricum blocată de `restrict=on`.

## Consecințe
* Lipsa IOMMU face ca un driver să poată, teoretic, programa DMA oriunde. Riscul e limitat
  pentru că driverul e un serviciu de sistem, nu un agent, iar agenții nu primesc niciodată
  capabilități `Device`. Un IOMMU (VT-d) rămâne pe ROADMAP.
* La oprirea procesului-driver, kernelul dezactivează bus-mastering-ul dispozitivului.
