# ADR-0006: Dashboard web (Next.js) ca primă interfață

* Stare: acceptat · Data: 2026-12-12

## Context
Administratorul a cerut ca prima interfață să fie un dashboard web, nu consola.

## Decizie
* `dashboard/`: Next.js 16 (App Router), JavaScript, doar `next`, `react` și `react-dom`.
* Citește starea direct din depozit (`ROADMAP.md`, `docs/TESTING.md`, `git log`, captura QEMU), fără bază de date.
* Poate rula doar sarcini dintr-o listă fixă (`check`, `qemu`); nu acceptă comenzi arbitrare.
* Rulează în containerul de dezvoltare (are Rust și QEMU) și ascultă **doar pe 127.0.0.1:3000**.

## Consecințe
+ Totul se vede și se pornește din browser, cu explicații în română.
− Node.js intră în imaginea de dezvoltare (~100 MB). PostgreSQL rămâne amânat.

## Evoluție
În v0.5 dashboard-ul devine interfața Planului de Control: agenți, propuneri, aprobări, audit.
