# Interfețele Cyber Defense Engine (proiectare)

Toate numerele și formatele de mai jos sunt **propuse**; devin ABI doar la implementare, cu
teste ABI. Convențiile existente rămân: little-endian, erori `ErrorCode`, texte UTF-8 în română.

## 1. ABI: evenimentul de securitate (`core/abi/src/secev.rs`)

```rust
pub struct SecRecord {          // 160 de octeți, fix
    pub seq: u64,               // 1, 2, 3, … fără goluri
    pub time_ns: u64,           // de la pornire
    pub kind: EventKind,        // u16
    pub severity: Severity,     // u8: Info, Scazut, Mediu, Ridicat, Critic
    pub source: Source,         // u8: Kernel, Service(pid), Agent(pid) — pus de kernel
    pub pid: u32,               // subiectul (0 = niciunul)
    pub mandate: u64,           // 0 = fără mandat
    pub args: [u64; 4],         // câmpuri numerice, semnificație pe tip
    pub text_len: u8,
    pub text: [u8; 63],         // neutralizat: fără control/newline, UTF-8 valid
    pub prev_hash: [u8; 32],    // SHA-256 al înregistrării precedente (lanțul)
}   // 8+8+2+1+1+4+8+32+1+63+32 = 160
```

`EventKind` (u16), grupat:

| Grup | Tipuri | `args` |
|---|---|---|
| Mandat | `MandateAllowed`, `MandateRefused`, `ApprovalAsked`, `ApprovalDecided`, `MandateExpired`, `DelegationRefused` | domeniu, risc, motiv |
| Capabilități | `CapDenied` (handle invalid / drepturi), `CapRevoked`, `GrantRefused` | handle, tip, drepturi |
| Procese | `ProcSpawn`, `ProcExit`, `ProcFault` (#PF/#GP/#UD în inel 3), `SyscallUnknown` | părinte, cod, vector, adresă |
| Resurse | `QuotaHit` (memorie/procese/acțiuni), `QueueFull` | resursă, valoare, limită |
| Rețea (de la `retea`, prin `AppendFinding` cu sursă de serviciu) | `NetConnect`, `NetRefused`, `NetDns`, `NetBlocked`, `NetVolume` | ip, port, octeți |
| Agenți | `DacpRejected`, `ModelClaimMismatch`, `ChatFlood` | — |
| Răspuns | `ContainmentAction`, `ContainmentRefused`, `EmergencyStop` | acțiune, țintă, incident |
| Jurnal | `Gap` (livrare pierdută), `Checkpoint` (sigiliu), `Finding` (constatare a unui serviciu) | contoare / hash |

## 2. Syscall-uri noi (kernel)

| Nr. | Nume | Argumente | Capabilitate | Efect |
|---|---|---|---|---|
| 0x84 | `SecRead` | `cap, after_seq, buf, len` | `AuditLog{READ}` | copiază înregistrările cu `seq > after_seq`; întoarce numărul |
| 0x85 | `SecSubscribe` | `cap, canal, filtru(mască tipuri, severitate min.)` | `AuditLog{READ}` + canal `SEND` | kernelul postează evenimentele noi pe canal (fără blocare; `Gap` la pierderi) |
| 0x86 | `SecAppend` | `cap, kind=Finding/Net*, args, text` | `AuditLog{APPEND}` | adaugă o constatare; sursa = PID-ul apelantului (pus de kernel) |
| 0x87 | `SecCheckpoint` | `cap, out` | `AuditLog{READ}` | `seq` curent + hash complet (sigiliu) |
| 0x88 | `Contain` | `cap, țintă(pid|mandat), acțiune, durată_s, incident` | `Containment` | vezi §3; întoarce `seq` al evenimentului `ContainmentAction` |
| 0x89 | `ContainRelease` | `cap, țintă, acțiune` | `Containment` | anulează o acțiune reversibilă |
| 0x8A | `ProcInspect` | `cap, pid, out` | `AuditLog{READ}` | instantaneu: nume, părinte, mandat, capabilități (tipuri/drepturi), memorie, stare |

Drepturi noi: `Rights::APPEND` pentru `AuditLog` (fără `WRITE`; nu există drept de ștergere).
`ObjectKind::Containment = 9` (nou). Niciuna dintre aceste capabilități nu poate apărea într-un
mandat; `ProcessCreate` refuză transferul lor către procese cu mandat.

## 3. Primitivele de izolare (`Contain`)

| Acțiune | Țintă | Reversibilă | Implementare în kernel |
|---|---|---|---|
| `Observa` | pid/mandat | da | doar marcaj + eveniment (detalii mai multe în jurnal) |
| `Limiteaza` | pid | da | cotă de CPU (scheduler: o rundă din N), cotă de memorie redusă |
| `Carantina` | pid/mandat | da | pauză (ca `mandate::pause`) + IPC nou refuzat + cozi înghețate |
| `IzoleazaRetea` | pid | da | mesaj de control către `retea`: închide socket-urile PID-ului, refuză noi |
| `RevocaCap` | pid + mască de tipuri | **nu** | revocă capabilitățile de tipul dat (ex. fabrica, rețeaua) + golește cozile (G7) |
| `Opreste` | pid/mandat | **nu** | `process::terminate` / `mandate::stop` |

Kernelul refuză (`PermissionDenied` + `ContainmentRefused`):
* ținte protejate: firele kernelului, consola, `aparare`, `criminalistica`, `log`, procesele fără
  mandat marcate „critice”;
* acțiuni ireversibile fără `incident` cu severitate `Critic` emisă de reguli **sau** fără
  aprobare din consolă (fluxul ADR-0009);
* mai mult de N acțiuni/minut (limită de rată configurabilă doar din consolă).

## 4. Protocoale IPC ale serviciilor (etichete `SERVICE_BASE + 0x50…`)

### `aparare`
| Etichetă | Cerere | Răspuns | Cine |
|---|---|---|---|
| `STATUS` | — | stare, detectoare active, incidente deschise, mod AI | oricine cu acces |
| `INCIDENTS` | `de_la:u32, max:u16` | listă (id, risc, stare, subiect, rezumat) | consola, agenți cu domeniul `aparare` |
| `INCIDENT` | `id:u32` | detaliu + evenimente-cheie + recomandări | idem |
| `PROPOSE` | `id, acțiune, motiv` | acceptată / refuzată (cu motiv) | agenți de securitate — **doar propunere** |
| `POLICY_SET` | politica (format §6) | — | doar expeditor 0 (consola) |
| `RELEASE` | `id, acțiune` | — | doar expeditor 0 |

### `analiza`
`ANALYZE`: pachet (antet + până la 64 de evenimente + context) → JSON validat (§5).
Acceptat doar de la `aparare` (PID verificat la pornire, canal dedicat).

### `intel`
`IOC_QUERY(tip, valoare)`, `IOC_ADD(tip, valoare, sursă, încredere)` (de la `aparare` și consolă:
„verificat”; de la agenți prin DACP: „neverificat”), `INCIDENT_STORE`, `SIMILAR(semnătură)`.

### `criminalistica`
`TIMELINE(filtru: pid | mandat | interval)`, `SEAL(de_la, până_la)` → pachet de dovezi,
`VERIFY(de_la, până_la)` → lanț valid / prima înregistrare invalidă, `REPORT(incident)` → text RO.

### `retea` (control, canal dat de kernel doar lui `aparare`)
`NET_BLOCK(pid)`, `NET_UNBLOCK(pid)`, `NET_ALLOW(pid, ip, port)`, `NET_STATS(pid)`.
Evenimentele de rețea sunt raportate de `retea` prin `SecAppend` (sursă = PID-ul lui `retea`).

## 5. Schema analizei AI (`analiza` → model, `response_format.json_schema`)

```json
{
  "clasificare": "recunoastere|sondare_capabilitati|abuz_resurse|escaladare|exfiltrare|
                  persistenta|injectie_prompt|agent_compromis|fals_pozitiv|necunoscut",
  "risc": "scazut|mediu|ridicat|critic",
  "incredere": 0,
  "evenimente_cheie": [1234, 1240],
  "corelari": ["incident 7: același program, aceeași secvență"],
  "explicatie": "text în română, max. 600 de caractere",
  "recomandare": "observa|alerta|limiteaza|carantina|izoleaza_retea|revoca|opreste"
}
```
Validare: enumerări exacte; `evenimente_cheie` ⊆ pachet; `incredere` 0–100; explicație ≤ 600;
la eșec → o reîncercare, apoi mod determinist. Ieșirea e etichetată „text generat de model”.

## 6. Politica de răspuns (doar din consolă)
Tabel `risc × tip_țintă → acțiune_maximă_automată` + `ai_poate_escalada: nu|reversibil` +
`aprobare_pentru: ireversibil` + limite de rată. Implicit: `scazut→observa`, `mediu→alerta`,
`ridicat→carantina`, `critic→carantina + cerere de aprobare pentru oprire`.

## 7. Interfața agenților AI
* Agenții obișnuiți: **niciuna**. Sunt subiecți ai monitorizării; nu pot citi jurnalul, nu pot
  afla dacă sunt în observație (evită adaptarea).
* Agenți de securitate: mandat cu domeniul nou **`aparare`** (nu protejat, dar care nu dă
  `Containment` sau `AuditLog`): `INCIDENTS`, `INCIDENT`, `PROPOSE` la `aparare`; `IOC_QUERY` la
  `intel`; DACP v2 `Intel` între ei.
* DACP v2: `Kind::Intel = 6` (conținut: tip IoC, valoare, încredere, incident); versiunea 2 a
  antetului; destinatarii tratează conținutul ca date nesigure.

## 8. Consola (propusă)
| Comandă | Efect |
|---|---|
| `aparare` | starea CDE, modul AI, politica activă |
| `incidente` / `incident <ID>` | lista / detaliul (evenimente, explicație, recomandări) |
| `raport incident <ID>` | raportul criminalistic în română |
| `carantina <PID>` / `elibereaza <PID>` | izolare manuală (rămâne disponibilă fără CDE: kernel direct) |
| `jurnal securitate [n]` | ultimele înregistrări structurate |
| `verifica jurnal` | verificarea lanțului de hash-uri + ultimul sigiliu |
| `politica raspuns` | afișare / modificare (asistent interactiv) |
| `ioc` / `ioc adauga …` | indicatori |
