# Interfețele dintre subsisteme

Regula proiectului: **nicio componentă nu se implementează înainte ca interfața ei să fie
definită aici** (și, unde e binară, în `core/abi`).

| # | Interfață | Între | Definiție | Stare |
|---|---|---|---|---|
| I1 | `BootInfo` + harta memoriei | bootloader → kernel | `core/abi/src/boot.rs` | cod + teste |
| I2 | Syscall ABI | task → kernel | `core/abi/src/syscall.rs` | cod + teste |
| I3 | Mesaj IPC | task ↔ task / serviciu | `core/abi/src/ipc.rs` | cod + teste |
| I4 | Capabilități și drepturi | kernel ↔ toți | `core/abi/src/cap.rs` | cod + teste |
| I5 | Log de diagnostic | toți → log | `core/abi/src/log.rs` | cod + teste |
| I6 | Coduri de eroare | toți | `core/abi/src/error.rs` | cod + teste |
| I7 | Driver | Driver Framework ↔ drivere | mai jos | specificație |
| I8 | Contract de serviciu | servicii ↔ clienți | mai jos | specificație |
| I9 | Interfețe interne kernel | mm / sched / int | mai jos | specificație |
| I10 | DACP | agent ↔ agent / Plan de Control | `ai/protocol/DACP.md` | specificație |
| I11 | ComputeBackend (HAL AI) | AI Runtime ↔ acceleratoare | mai jos | specificație |
| I12 | Mandatul agentului (Mod Standard / Autonom) | administrator → Plan de Control → agent | `core/abi/src/mandate.rs`, docs/AUTONOMY.md | cod + teste |

## I1 — Boot
* Bootloaderul sare în `kernel_main(info: &'static BootInfo) -> !` cu `rdi = &BootInfo`.
* Garanții la intrare: long mode, întreruperi dezactivate, paginare activă, kernel mapat la
  `0xFFFF_FFFF_8000_0000`, toată memoria fizică mapată la `physical_memory_offset`, stivă de
  minimum 64 KiB, harta memoriei sortată și fără suprapuneri.
* Kernelul apelează `BootInfo::validate()` și `validate_memory_map()` înainte de orice altceva.
  La eșec, se oprește cu mesaj pe serial.

## I2 — Syscall
Specificația completă (registre, cele 20 de apeluri, verificări, formate):
[docs/kernel/SYSCALLS.md](kernel/SYSCALLS.md). Reguli: orice pointer primit este
verificat că aparține spațiului utilizator al apelantului; orice handle este verificat în
tabelul apelantului; numerele necunoscute întorc `Unsupported`.

## I3/I4 — IPC și capabilități
* Canalul are două capete; fiecare capăt este o capabilitate `Channel` cu drepturi `SEND`/`RECV`.
* `ChannelSend` cere `SEND`; capabilitățile atașate trebuie să aibă `GRANT` și sunt **mutate**
  (nu copiate) din emitent în receptor.
* Kernelul suprascrie `sender` cu identificatorul task-ului emitent.
* Coada are capacitate fixă (64); când e plină, emitentul se blochează. Modul neblocant
  (`WouldBlock`) este definit în ABI, dar **nu este încă implementat** (v0.2).
* `ChannelCall` (RPC): kernelul atașează un capăt de răspuns de unică folosință, ultimul în
  mesaj, cu indicatorul `CALL`.

## I7 — Driver (proiect Rust, în kernel pentru v0.1)
```rust
pub trait Driver {
    fn name(&self) -> &'static str;
    fn probe(&mut self, hw: &HardwareInfo) -> Result<(), ErrorCode>;
    fn init(&mut self) -> Result<(), ErrorCode>;
    fn handle_irq(&mut self, vector: u8);   // fără alocări și fără blocare
    fn shutdown(&mut self);
}
```
În user space (v0.3), aceleași operații devin mesaje IPC, iar accesul la hardware vine din
capabilitățile `Irq`, `IoPort` și `Memory`.

## I8 — Contract de serviciu
Orice serviciu:
* se înregistrează la pornire într-un registru de nume (`"log"`, `"monitor"`, `"storage"`…);
* răspunde la `PING` (payload gol), `STATUS` (stare UTF-8 sau structură) și `SHUTDOWN` (cere `MANAGE`);
* își definește metodele de la `0x1000` în `services/<nume>/PROTOCOL.md`;
* răspunde cu `REPLY`; la eroare, cu `REPLY|ERROR` și un `ErrorCode` LE pe 4 octeți.

| Serviciu | Rol | Etapă |
|---|---|---|
| `log` | Agregare loguri, filtrare după nivel/subsistem | v0.1 |
| `monitor` | CPU, memorie, task-uri | v0.1 |
| `users` | Identități, grupuri, acordare de capabilități | v0.2 |
| `storage` | Blocuri, sistem de fișiere | v0.3 |
| `net` | Interfețe, socket-uri | v0.3 |
| `update` | Imagini semnate, rollback | v0.5 |
| `control` | Planul de Control AI (politici, aprobare, audit) | v0.5 |

## I9 — Interfețe interne ale kernelului
```rust
// mm
pub trait FrameAllocator { fn alloc(&mut self) -> Option<PhysFrame>; fn free(&mut self, f: PhysFrame); }
pub trait AddressSpace   { fn map(&mut self, v: VirtPage, f: PhysFrame, flags: PageFlags) -> Result<(), ErrorCode>;
                           fn unmap(&mut self, v: VirtPage) -> Result<PhysFrame, ErrorCode>; }
// int
pub fn register_irq(vector: u8, handler: fn(&InterruptFrame)) -> Result<(), ErrorCode>;
// sched
pub fn spawn(entry: fn() -> !, name: &'static str) -> Result<TaskId, ErrorCode>;
pub fn yield_now(); pub fn block_current(reason: BlockReason); pub fn wake(id: TaskId);
```

## I11 — ComputeBackend
```text
enumerate() -> [DeviceInfo{kind: Cpu|Cuda|Rocm|Npu, memory, features}]
load(model_blob, device) -> ModelHandle
infer(ModelHandle, input_tensors) -> output_tensors
unload(ModelHandle)
```
Backend-ul `Cpu` este obligatoriu și singurul folosit în teste; celelalte sunt opționale.
