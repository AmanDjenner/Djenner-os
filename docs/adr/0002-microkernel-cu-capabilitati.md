# ADR-0002: Microkernel cu capabilități

* Stare: acceptat · Data: 2026-12-12

## Decizie
Microkernel. În ring 0 rămân doar memoria, scheduler-ul, întreruperile, IPC-ul, capabilitățile
și driverele minime de boot. Securitatea se bazează pe capabilități cu drepturi care pot doar
să scadă.

## Motivare
Analiza completă e în `docs/kernel/KERNEL_ARCHITECTURE.md`. Pe scurt: izolarea agenților AI și
recuperarea după erori sunt cerințe de bază, iar monolitul nu le poate garanta.

## Riscuri
Costul IPC. Îl măsurăm din v0.1 (IPC-01) și îl atenuăm cu RPC sincron cu comutare directă și
cu transfer zero-copy prin capabilități `Memory`.
