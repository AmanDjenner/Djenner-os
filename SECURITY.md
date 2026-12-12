# Securitate

Modelul de securitate al sistemului este descris în
[docs/kernel/SECURITY_MODEL.md](docs/kernel/SECURITY_MODEL.md).

## Reguli pentru dezvoltare (oameni și agenți AI)
* Kernelul se testează **numai în QEMU** până la o versiune verificată. Nicio instalare pe disc
  real, nicio modificare a partițiilor sau a bootloaderului Windows fără aprobarea explicită a
  administratorului.
* Nu se publică servicii sau porturi pe internet fără aprobare.
* Secretele (chei API, parole) nu se scriu în repository; `.env` este ignorat de Git.
* Ștergerile ireversibile și operațiunile privilegiate pe gazdă cer aprobare.

## Raportarea vulnerabilităților
Proiectul este în faza de proiectare. Problemele se raportează administratorului proiectului
printr-un canal privat, nu în issue-uri publice.
