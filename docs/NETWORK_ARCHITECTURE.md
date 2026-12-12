# Arhitectura rețelei DJENNER OS (v0.3)

Decizia: [ADR-0010](adr/0010-retea-driver-in-spatiul-utilizator.md).

```
 consolă / agenți (inelul 3)          serviciul `retea` (inelul 3)               kernel
 ───────────────────────────  IPC    ─────────────────────────────────  syscall  ─────────────────────
 ping, dns, conexiuni, TCP  ──────►  smoltcp: Ethernet ARP IPv4 ICMP   ───────►  PCI (enumerare, BAR)
 (djenner_abi::net)                  UDP TCP DHCP DNS                            DeviceMap / DmaAlloc
                                     driver virtio-net (cozi, DMA)    ◄───────  MSI-X → „livrare-irq”
                                                                       label::IRQ   → mesaj pe canal
```

## Componente
| Componentă | Unde | Fișier |
|---|---|---|
| Enumerare PCI, BAR-uri, MSI-X, livrarea întreruperilor | kernel | `kernel/src/pci.rs` |
| Syscall-uri pentru drivere (`DeviceInfo`, `DeviceConfigRead`, `DeviceMap`, `DmaAlloc`) | kernel | `kernel/src/syscall.rs` |
| Pagini de dispozitiv (necacheate, nu se eliberează în PMM; refuzate ca buffere) | kernel | `kernel/src/memory.rs` |
| Driver virtio-net modern (cozi split de 64, MSI-X, interogare dacă lipsește MSI-X) | serviciul `retea` | `user/programs/src/bin/retea.rs` |
| Stiva TCP/IP | smoltcp 0.12, în același proces | idem |
| Protocolul IPC al serviciului | ABI | `core/abi/src/net.rs` |
| Laboratorul QEMU | Docker + QEMU | `scripts/qemu-net.sh`, `docker-compose.yml` |

## Protocolul `retea` (`djenner_abi::net`)
`STATUS`, `PING`, `DNS`, `TCP_CONNECT`, `TCP_SEND`, `TCP_RECV`, `TCP_CLOSE`, `UDP_QUERY`,
`CONNECTIONS`. Formatul binar exact e descris în `core/abi/src/net.rs`.

* Serviciul are un singur fir. Operațiile lungi (ping, DNS, conectare, primire) sunt ținute
  în așteptare, iar răspunsul se trimite când vine rezultatul sau la termenul lor (max. 30 s).
  În acest timp, serviciul continuă să răspundă la alte cereri.
* **Izolare:** fiecare socket aparține PID-ului pus de kernel în antet. Un proces nu poate
  trimite, primi sau închide pe socket-ul altuia. Limite: 8 socket-uri pe proces, 32 în total.
* Toate datele de rețea sunt validate de smoltcp. Cererile IPC sunt verificate ca lungime și
  conținut, iar o cerere invalidă primește răspuns `ERROR` cu explicația în română.

## Laboratorul (izolat)
* QEMU rulează în containerul `qemu` / `vm`, legat doar la rețeaua Docker **internă** `lab`
  (`internal: true`, fără rută spre internet).
* Mașina virtuală: placa `virtio-net-pci`, rețeaua „user” (slirp). DHCP dă 10.0.2.15/24, ruta
  10.0.2.2 și DNS-ul 10.0.2.3, care întreabă DNS-ul Docker.
* Numele serviciilor locale (`llm`) se rezolvă, iar numele de internet nu (testul NET-06).
* Redirecționări explicite: `10.0.2.100:8080` → `llm:8080` și `10.0.2.101:7` → ecou TCP (teste).
* Niciun port al mașinii virtuale nu e publicat. Ecranul ajunge în browser prin containerul
  `novnc` (`127.0.0.1:6080`), singurul legat și la rețeaua implicită.
* Fără laborator (`DJENNER_LAB` nesetat), QEMU folosește `restrict=on`: mașina virtuală nu
  poate contacta nimic.

## Comenzi de consolă
`retea`, `interfete`, `ip`, `ping <adresa|nume>`, `dns <domeniu>`, `conexiuni`
(vezi [CONSOLE.md](CONSOLE.md)).

## Limitări
* Doar IPv4 și o singură placă, pe magistrala PCI 0. Fără IOMMU (vezi ADR-0010).
* Serviciul nu e repornit automat dacă se oprește.
* Socket-urile unui proces oprit rămân deschise până la închiderea lor de către celălalt capăt
  sau până la expirarea TCP (60 s de inactivitate).
