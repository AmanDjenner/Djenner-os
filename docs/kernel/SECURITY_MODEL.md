# Modelul de securitate

## Fundament: capabilități (`core/abi/src/cap.rs`)
* Fără utilizator „root” și fără acces ambiental. Un task poate folosi doar handle-urile pe care
  le are.
* Drepturile pot doar scădea la derivare. Invariantul e verificat exhaustiv de testul
  `restrict_nu_adauga_niciodata_drepturi`.
* Transferul unei capabilități cere `GRANT`.
* Kernelul verifică drepturile la **fiecare** syscall (docs/kernel/SYSCALLS.md).
* Fiecare capabilitate are un identificator și un părinte. `HandleRevoke` retrage tot arborele
  derivat, în orice proces (testul CAP-01).
* Capabilitățile sunt **mutate** (nu copiate) în mesaje și la crearea proceselor.

## Izolare
* Fiecare proces are propriul spațiu de adrese (v0.2, testul USR-02), NX și W^X obligatorii
  (ELF-urile cu segmente W+X sunt respinse), pagina 0 nemapată, inelul 3, SMEP și SMAP.
* O excepție în inelul 3 oprește doar procesul vinovat. Memoria și capabilitățile lui sunt
  eliberate (USR-03, MEM-04), iar un serviciu defect nu blochează sistemul (SVC-02).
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
* Mandatele sunt aplicate în kernel (v0.2, `kernel/src/mandate.rs`): domeniu, acțiuni,
  durată, memorie, procese și delegare doar descrescătoare. Nu există syscall care modifică un
  mandat.
* Oprirea de urgență (PAUSE, STOP) rulează în firul kernelului, din consola de administrare.
  STOP retrage toate capabilitățile etichetate cu mandatul, apoi termină procesele (MND-K2).
  ROLLBACK este refuzat explicit: nu există încă instantanee.
* Cererile `AskHuman` (ireversibil în regim standard) blochează agentul în kernel până la
  `aproba` / `respinge` din consolă; fără răspuns în 120 s, acțiunea este refuzată (v0.2.1).
* Procesele pornite din consolă primesc doar capabilitățile generate din mandat; fără mandat,
  niciuna. Agenții pornesc doar sub mandat, iar serviciile și programele interne nu pot fi
  pornite manual (refuz implicit pentru programele necunoscute politicii).
* Delegarea (sub-agenți) este o permisiune separată a mandatului, verificată la `ProcessCreate`.
* Paznicul kernelului oprește mandatele expirate, independent de agenți.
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
| Pointer ostil în syscall | Întregul interval este validat (jumătatea utilizator, mapat `USER`, fără depășire) înainte de acces; copiere prin harta fizică (SYS-01) |
| Proces care citește/scrie memoria kernelului sau execută `cli` | Tabele de pagini fără `USER`, IOPL 0 → excepție → doar procesul e oprit (USR-03) |
| Serviciu care cade | Izolat ca proces; clienții primesc `ChannelClosed` (SVC-02). Repornirea automată: încă nu |
| Capabilitate „ascunsă” într-un mesaj neprimit în timpul revocării | **Limitare cunoscută:** `HandleRevoke` nu atinge mesajele aflate în cozi; ele sunt eliberate la distrugerea canalului |
| `BootInfo` corupt | `validate()` + `validate_memory_map()` înainte de folosire |
| Actualizare compromisă | Imagini semnate + rollback (serviciul `update`, v0.5) |
