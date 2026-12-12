# ADR-0005: Docker ca laborator, QEMU pentru kernel

* Stare: acceptat · Data: 2026-12-12

## Context
Gazda este Windows 11. Docker **nu** rulează kernelul DJENNER: containerele folosesc kernelul
gazdei. Kernelul nostru are nevoie de o mașină virtuală.

## Decizie
* Imaginea `docker/Dockerfile.dev` conține tot lanțul: Rust, QEMU, OVMF (firmware UEFI), clang/lld, Python.
* QEMU rulează **în container**, deci nu trebuie instalat nimic pe Windows în afară de Docker Desktop.
* Codul se poate compila și testa (T1, T2) și direct pe Windows cu `scripts/check.ps1`.
* PostgreSQL, Next.js, llama.cpp și monitorizarea se adaugă în `docker-compose.yml` abia în
  etapa în care există cod care le folosește (vezi `ROADMAP.md`), conform regulii „fără
  dependențe inutile”.

## Avertisment
Pe Windows, calea proiectului conține caractere chirilice (`Новая папка (5)`). Dacă Docker
Desktop sau QEMU au probleme cu montarea, mutați proiectul într-o cale ASCII (de ex. `C:\dev\DJENNER-OS`).
