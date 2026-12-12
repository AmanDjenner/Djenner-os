# Cum contribui

1. **Interfața înaintea implementării.** O componentă nouă începe cu interfața ei în
   `docs/INTERFACES.md` (și în `core/abi`, dacă e binară).
2. **Teste pentru fiecare componentă.** Logica pură se testează pe host; tot ce atinge
   hardware-ul se testează în QEMU. Nu se declară funcțional nimic netestat.
3. **`scripts/check.ps1` / `scripts/check.sh` trebuie să treacă** (fmt, clippy `-D warnings`,
   teste, build cross) înainte de fiecare commit.
4. **Decizii documentate.** Orice decizie arhitecturală are un ADR în `docs/adr/`.
5. **Fără dependențe inutile.** Fiecare dependență nouă se justifică în ADR sau în PR.
6. **Limbă.** Documentația și mesajele pentru administrator sunt în română. Identificatorii din
   cod sunt în engleză. Testele pot avea nume în română.
7. **Git.** Lucrul se face pe ramuri (`etapa-N/subiect`), cu commit-uri mici și descriptive.
