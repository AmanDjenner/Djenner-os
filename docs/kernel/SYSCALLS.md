# ABI-ul syscall-urilor (v0.2.1)

Sursa de adevăr: `core/abi/src/syscall.rs` (numere stabile, testate pe host) și
`kernel/src/syscall.rs` (implementarea). Biblioteca programelor: `user/rt` (`djenner-rt`).

## Convenția de apel
| Registru | Rol |
|---|---|
| `rax` | numărul syscall-ului |
| `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` | argumentele 1–6 (`r10` în loc de `rcx`, distrus de `syscall`) |
| `rax` la revenire | `0` = succes, altfel `ErrorCode` (`core/abi/src/error.rs`) |
| `rdx` la revenire | valoarea întoarsă (0 la eroare) |

* Intrare cu instrucțiunea `syscall` (MSR-urile `STAR`/`LSTAR`/`SFMASK`). `SFMASK` șterge
  `IF`, `DF`, `TF`, `AC`: syscall-urile rulează cu întreruperile oprite, pe stiva de kernel a
  procesului. Ieșirea se face cu `iretq` (același drum ca întreruperile), ceea ce permite
  comutarea de context la ieșirea din orice syscall.
* Un număr necunoscut întoarce `Unsupported`. Nimic nu provoacă panică în kernel.
* Fiecare pointer este verificat **înainte** de acces: intervalul trebuie să fie în jumătatea
  utilizator (`< 0x0000_7FFF_FFFF_F000`), să nu înceapă în pagina 0, să nu depășească prin
  adunare și să fie mapat cu bitul `USER` (și `WRITABLE` pentru destinații). Altfel întoarce
  `InvalidArgument`. Kernelul copiază prin harta fizică, deci nu dezactivează SMAP.
* Handle-ul `0` este întotdeauna invalid. Un handle inexistent sau de alt tip întoarce
  `InvalidHandle`, iar drepturile insuficiente întorc `PermissionDenied`.
* Pentru un proces cu mandat, acțiunile mediate (memorie, procese, conectare la servicii) sunt
  evaluate de `Mandate::decide` în kernel înainte de execuție. Vezi docs/AUTONOMY.md.

## Lista syscall-urilor

Numele din cerința v0.2 sunt adaptate la convențiile existente (ABI-ul v0.1 nu s-a schimbat).

| Nr. | Nume | Cerința v0.2 | Argumente | Retur (`rdx`) | Verificări |
|---|---|---|---|---|---|
| `0x00` | `Log` | `log_write` | `level, subsystem, ptr, len` (≤ 512 B, UTF-8) | — | nivel și subsistem valide, pointer, UTF-8 |
| `0x01` | `Yield` | `process_yield` | — | — | — |
| `0x02` | `Exit` | `process_exit` | `code` | nu revine | — |
| `0x03` | `Sleep` | — | `ns` | — | — |
| `0x04` | `ClockMonotonic` | — | — | ns de la pornire | — |
| `0x10` | `ChannelCreate` | — | — | `h1 \| h2 << 32` | — |
| `0x11` | `ChannelSend` | `ipc_send` | `h, msg_ptr, msg_len, caps_ptr, caps_len` | — | `SEND`; antet valid; ≤ 4 capabilități, fiecare cu `GRANT`, diferite de `h`; indicatorul `CALL` e rezervat kernelului |
| `0x12` | `ChannelRecv` | `ipc_receive` | `h, buf_ptr, buf_len, caps_ptr, flags` | octeți scriși | `RECV`; destinațiile validate **înainte** de scoaterea mesajului din coadă; `flags` (v0.2.2): `recv_flags::NONBLOCK` = 1 → `WouldBlock` dacă nu există mesaj; alți biți → `InvalidArgument` (valoarea 0 păstrează comportamentul vechi) |
| `0x13` | `ChannelCall` | — (RPC) | `h, msg_ptr, msg_len, reply_ptr, reply_len` | octeți răspuns | `SEND`; canal de răspuns de unică folosință creat de kernel |
| `0x15` | `ChannelCallStart` | — (RPC asincron, v0.5) | `h, msg_ptr, msg_len` | handle `RECV` al răspunsului | `SEND`; ca `ChannelCall`, dar nu așteaptă: canalul de răspuns e creat tot de kernel (indicatorul `CALL` nu poate fi pus de procese) |
| `0x20` | `HandleClose` | — | `h` | — | handle existent |
| `0x21` | `HandleRestrict` | — | `h, rights_mask` | handle nou | drepturile pot doar scădea |
| `0x22` | `HandleInspect` | `capability_query` | `h` | `kind << 32 \| rights` | handle existent |
| `0x23` | `HandleRevoke` | — | `h` | câte au fost retrase | retrage toți descendenții (în orice proces); `h` rămâne |
| `0x30` | `MemoryMap` | `memory_allocate` | `hint, len, rights` | adresa | `READ` obligatoriu; `len > 0`; cota procesului; limita mandatului; fără suprapuneri; memoria e zero-inițializată, niciodată executabilă |
| `0x31` | `MemoryUnmap` | `memory_release` | `addr, len` | — | doar memorie anonimă proprie (codul și stiva nu pot fi demapate) |
| `0x40` | `ProcessCreate` | `process_create` | `factory, name_ptr, name_len, caps_ptr, caps_len, mandate_ptr` | handle `Task` | capabilitate fabrică (`Task`/`FACTORY`, `MANAGE`); capabilitățile date copilului sunt **mutate**; mandatul copilului doar reduce (`can_delegate`); limita de procese a mandatului |
| `0x41` | `ProcessTerminate` | — (v0.2.1) | `task_handle` | — | `MANAGE` pe handle-ul `Task` al copilului; sub mandat: acțiune **ireversibilă** în „alți agenți” (standard → așteaptă `aproba`/`respinge`, max. 120 s; autonom → doar dacă e pre-autorizată) |
| `0x50` | `ServiceConnect` | `service_connect` | `directory, name_ptr, name_len` | handle `SEND` | capabilitate director (`Service`/`DIRECTORY`, `READ`); domeniul serviciului trebuie să fie în mandat |
| `0x51` | `SystemInfo` | — | `sysinfo, buf_ptr, buf_len` | 72 | capabilitate `Service`/`SYSTEM_INFO` |
| `0x60` | `MandateQuery` | — | `buf_ptr, buf_len` | 56 | `NotFound` fără mandat; doar citire: **nu există syscall care modifică un mandat** |

| `0x80` | `DeviceInfo` | — (v0.3) | `dev, buf_ptr, buf_len` | 136 | `MANAGE` pe o capabilitate `Device` (ADR-0010); `djenner_abi::device::DeviceInfo` |
| `0x81` | `DeviceConfigRead` | — (v0.3) | `dev, offset, len` | valoarea | `len` ∈ {1,2,4}, aliniat, `offset` ≤ 0xFF; doar citire |
| `0x82` | `DeviceMap` | — (v0.3) | `dev, bar, offset, len` | adresa virtuală | BAR de memorie, `offset` multiplu de 4096, în limitele BAR-ului; pagini necacheate, marcate „dispozitiv” |
| `0x83` | `DmaAlloc` | — (v0.3) | `dev, phys_ptr` | adresa virtuală | o pagină din cota procesului; adresa fizică scrisă la `phys_ptr`; DMA-ul se oprește la terminarea procesului |

`ChannelRecv` (v0.3): `recv_flags::TIMEOUT` = 2, cu termenul în ns în al 6-lea argument → `Timeout`.
Mesajele `label::IRQ` (expeditor 0) sunt trimise de kernel serviciului-driver la fiecare întrerupere.

`ProcessCreate` sub mandat cere în plus permisiunea de delegare a mandatului și refuză
programele interne (servicii, programe de test).

## Formate
* Mesaj IPC: `MessageHeader` (16 octeți, `core/abi/src/ipc.rs`) + payload (≤ `PAYLOAD_MAX`).
  Câmpul `sender` este suprascris de kernel, deci nu poate fi falsificat.
* `ChannelCall`: serverul primește mesajul cu indicatorul `CALL`, iar ultima capabilitate
  atașată este capătul de răspuns (doar `SEND`). Serverul răspunde cu `REPLY` (sau
  `REPLY|ERROR` și o explicație în română), apoi închide capătul.
* `SystemStats`: 9 × u64, `core/abi/src/sysinfo.rs`.
* `MandateQuery`: `Mandate::encode()` (32 octeți), apoi consumul: `actions` u32 @32,
  `elapsed_s` u64 @36, `memory_mib` u32 @44, `processes` u32 @48, indicatori u32 @52
  (bit 0 = `Mandate::FLAG_DELEGATION`; până la v0.2 erau rezervați, cu valoarea 0).

## Capabilitățile inițiale ale unui proces
Programul primește în handle-urile 1, 2, … capabilitățile date la creare, în ordine. Serviciile:
`log` → 1 = canalul de ascultare; `monitor` → 1 = ascultare, 2 = `SYSTEM_INFO`.

Proces pornit din consolă sub mandat (`porneste p --mandat <ID>`): 1 = directorul de servicii,
apoi fabrica de procese (doar cu delegare), apoi `SYSTEM_INFO` (doar cu domeniul „servicii”),
apoi (v0.2.2) capătul de primire al canalului de conversație cu consola (doar `RECV`; mesaje cu
eticheta `label::CHAT`, răspunsul pe capătul de răspuns al apelului). Sub-agenții creați cu
`ProcessCreate` nu primesc canal de conversație.
`djenner_rt::agent_caps` calculează aceste handle-uri din `MandateQuery`. Un proces pornit fără
mandat nu primește nicio capabilitate.

## Teste
T1: `core/abi` (numere stabile, decodarea numerelor necunoscute, formatele de mesaj, mandat,
statistici). T3: SYS-01 (9 cazuri invalide), USR-01…03, MEM-04, PRC-01, IPC-03, CAP-01,
MND-K1…K3 — vezi docs/TESTING.md.
