# Modelul de securitate

## Fundament: capabilități (`core/abi/src/cap.rs`)
* Fără utilizator „root” și fără acces ambiental. Un task poate folosi doar handle-urile pe care
  le are.
* Drepturile pot doar scădea la derivare. Invariantul e verificat exhaustiv de testul
  `restrict_nu_adauga_niciodata_drepturi`.
* Transferul unei capabilități cere `GRANT`.
* Kernelul verifică drepturile la **fiecare** syscall.

## Izolare
* Fiecare task are propriul spațiu de adrese (v0.2), NX și W^X obligatorii, pagina 0 nemapată.
* Agenții AI sunt task-uri obișnuite, fără privilegii speciale. Un agent compromis are doar
  capabilitățile primite.

## Controlul AI-ului
* Agenții nu primesc capabilități de administrare (`MANAGE`) asupra serviciilor. Ei trimit
  **propuneri** către Planul de Control (`ai/protocol/DACP.md`).
* Clasele de risc sunt `read`, `reversible` și `irreversible`. În Mod Standard, ultima necesită
  aprobare umană. În Mod Autonom, este permisă doar în domeniile pre-autorizate de mandat
  (docs/AUTONOMY.md, `Mandate::decide`).
* Domeniile protejate (kernel/boot/firmware, discuri, politici și mandate, audit, oprire de
  urgență) nu pot intra în niciun mandat.
* Oprirea de urgență revocă toate capabilitățile mandatului; agentul nu deține capabilitatea
  ei. Necesită revocarea capabilităților în kernel (v0.2).
* Fiecare propunere și decizie se scrie în jurnalul de audit, append-only (capabilitate
  `AuditLog` fără `WRITE` de modificare), cu explicație în română.
* Agenții nu pot modifica kernelul, politicile de securitate sau propriile capabilități.

## Amenințări luate în calcul (prima iterație)
| Amenințare | Atenuare |
|---|---|
| Agent AI care încearcă acțiuni nepermise | Capabilități restrânse + Plan de Control + audit |
| Agent autonom care își lărgește mandatul sau își șterge urmele | Domenii protejate nedelegabile; delegarea doar reduce (testat); audit append-only |
| Agent autonom scăpat de sub control | Limite de acțiuni/timp, oprire automată la anomalii, oprire de urgență cu revocare |
| Mesaj IPC malformat | `MessageHeader::decode` respinge câmpurile invalide (testat) |
| Pointer ostil în syscall | Verificarea apartenenței la user space înainte de acces |
| `BootInfo` corupt | `validate()` + `validate_memory_map()` înainte de folosire |
| Actualizare compromisă | Imagini semnate + rollback (serviciul `update`, v0.5) |
