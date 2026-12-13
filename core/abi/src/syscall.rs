//! Interfața apelurilor de sistem.
//!
//! Convenție de apel (instrucțiunea `syscall`, x86-64):
//!
//! | Registru | Rol                                   |
//! |----------|---------------------------------------|
//! | `rax`    | numărul syscall-ului ([`Syscall`])    |
//! | `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` | argumentele 0–5 |
//! | `rax` (retur) | 0 = succes, altfel [`crate::error::ErrorCode`] |
//! | `rdx` (retur) | valoarea rezultată, dacă există  |
//!
//! `rcx` și `r11` sunt distruse de instrucțiunea `syscall` însăși.
//!
//! Setul este intenționat mic: kernelul expune doar mecanisme (timp de execuție,
//! memorie, IPC, capabilități). Politicile, inclusiv cele AI, stau în servicii.

/// Numerele syscall-urilor. Valorile sunt stabile și grupate pe familii.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syscall {
    /// Scrie o linie în jurnalul kernelului. `(level, subsystem, ptr, len)`.
    Log = 0x00,
    /// Cedează procesorul altui task.
    Yield = 0x01,
    /// Termină task-ul curent. `(exit_code)`.
    Exit = 0x02,
    /// Suspendă task-ul. `(nanoseconds)`.
    Sleep = 0x03,
    /// Timpul monoton de la pornire, în nanosecunde (în `rdx`).
    ClockMonotonic = 0x04,

    /// Creează o pereche de capete de canal. Retur: două handle-uri.
    ChannelCreate = 0x10,
    /// Trimite un mesaj. `(handle, msg_ptr, msg_len, caps_ptr, caps_len)`.
    ChannelSend = 0x11,
    /// Primește un mesaj. `(handle, buf_ptr, buf_len, caps_ptr, flags)`.
    ChannelRecv = 0x12,
    /// Trimite și așteaptă răspunsul (RPC sincron).
    ChannelCall = 0x13,
    /// RPC asincron (v0.5, ADR-0016 §2): ca `ChannelCall`, dar nu așteaptă.
    /// `(handle, msg_ptr, msg_len)`; kernelul creează canalul de răspuns de unică folosință
    /// (capătul serverului, doar `SEND`, pleacă ultimul în mesaj, cu `CALL`). Retur în `rdx`:
    /// handle cu `RECV` pe care sosește răspunsul (de citit cu `ChannelRecv`).
    ChannelCallStart = 0x15,

    /// Închide un handle.
    HandleClose = 0x20,
    /// Duplică un handle cu drepturi reduse. `(handle, rights_mask)`.
    HandleRestrict = 0x21,
    /// Citește tipul obiectului și drepturile unui handle.
    HandleInspect = 0x22,

    /// Mapează memorie anonimă. `(addr_hint, len, rights)`.
    MemoryMap = 0x30,
    /// Demapează memorie. `(addr, len)`.
    MemoryUnmap = 0x31,

    /// Creează un proces dintr-un program al imaginii de boot.
    /// `(factory_handle, name_ptr, name_len, caps_ptr, caps_len, mandate_ptr)`;
    /// capabilitățile din `caps` sunt mutate în proces (handle-urile 1, 2, ...);
    /// `mandate_ptr` = 0 moștenește mandatul părintelui, altfel un sub-mandat
    /// codat cu `Mandate::encode`. Retur în `rdx`: handle `Task` către copil.
    ProcessCreate = 0x40,
    /// Oprește un proces copil. `(task_handle)` — cere `MANAGE` pe handle-ul `Task`
    /// primit de la `ProcessCreate`. Acțiune **ireversibilă** în domeniul „alți agenți”:
    /// sub mandat, în regim standard cere aprobarea administratorului.
    ProcessTerminate = 0x41,

    /// Retrage toate capabilitățile derivate din handle (handle-ul rămâne). `(handle)`.
    HandleRevoke = 0x23,

    /// Conectare la un serviciu după nume. `(directory_handle, name_ptr, name_len)`.
    /// Retur în `rdx`: handle `Channel` cu drept `SEND` către serviciu.
    ServiceConnect = 0x50,
    /// Statistici de sistem (`crate::sysinfo::SystemStats`). `(sysinfo_handle, buf_ptr, buf_len)`.
    SystemInfo = 0x51,

    /// Copiază mandatul procesului curent (`Mandate::encode`) și consumul lui.
    /// `(buf_ptr, buf_len)`; `NotFound` dacă procesul nu lucrează sub mandat.
    MandateQuery = 0x60,

    /// Descrierea dispozitivului (`crate::device::DeviceInfo`). `(device_handle, buf_ptr, buf_len)`.
    DeviceInfo = 0x80,
    /// Citește spațiul de configurare PCI. `(device_handle, offset, len)`, `len` ∈ {1, 2, 4};
    /// retur în `rdx`: valoarea. Scrierea nu e permisă (ADR-0010).
    DeviceConfigRead = 0x81,
    /// Mapează un BAR de memorie, necacheat. `(device_handle, bar, offset, len)`;
    /// retur în `rdx`: adresa virtuală în proces.
    DeviceMap = 0x82,
    /// O pagină fizică pentru DMA (scăzută din cota procesului). `(device_handle)`;
    /// retur în `rax` = 0, `rdx`: adresa virtuală; adresa fizică e scrisă la `phys_ptr`
    /// dacă `rsi` ≠ 0.
    DmaAlloc = 0x83,
    /// Jurnalul de securitate (ADR-0012): `(cap AuditLog READ, după_seq, buf, len)` →
    /// numărul de înregistrări de 160 o copiate (cele cu `seq > după_seq`, din memorie).
    SecRead = 0x84,
    /// `(cap AuditLog READ, handle canal SEND)`: kernelul anunță pe canal înregistrările noi
    /// (mesaj `SEC_NOTIFY` cu ultimul `seq`, fără blocare, cel mult unul în așteptare).
    SecSubscribe = 0x85,
    /// `(cap AuditLog APPEND, buf, len)`: o constatare (`secev::APPEND_HEADER` + text);
    /// sursa și autorul le pune kernelul. Întoarce `seq`.
    SecAppend = 0x86,
    /// `(cap AuditLog READ, out)`: sigiliul curent (`secev::CHECKPOINT_SIZE` octeți).
    SecCheckpoint = 0x87,
    /// `(cap Containment, pid, acțiune, incident)`: izolare reversibilă (`contain`).
    Contain = 0x88,
    /// `(cap Containment, pid)`: eliberarea din carantină.
    ContainRelease = 0x89,
}

impl Syscall {
    /// Toate syscall-urile definite.
    pub const ALL: [Syscall; 31] = [
        Self::Log,
        Self::Yield,
        Self::Exit,
        Self::Sleep,
        Self::ClockMonotonic,
        Self::ChannelCreate,
        Self::ChannelSend,
        Self::ChannelRecv,
        Self::ChannelCall,
        Self::ChannelCallStart,
        Self::HandleClose,
        Self::HandleRestrict,
        Self::HandleInspect,
        Self::MemoryMap,
        Self::MemoryUnmap,
        Self::ProcessCreate,
        Self::ProcessTerminate,
        Self::HandleRevoke,
        Self::ServiceConnect,
        Self::SystemInfo,
        Self::MandateQuery,
        Self::DeviceInfo,
        Self::DeviceConfigRead,
        Self::DeviceMap,
        Self::DmaAlloc,
        Self::SecRead,
        Self::SecSubscribe,
        Self::SecAppend,
        Self::SecCheckpoint,
        Self::Contain,
        Self::ContainRelease,
    ];

    /// Numărul stabil al syscall-ului.
    pub const fn number(self) -> u64 {
        self as u64
    }

    /// Decodează numărul din `rax`. `None` înseamnă syscall necunoscut
    /// (kernelul răspunde cu `ErrorCode::Unsupported`).
    pub const fn from_number(n: u64) -> Option<Self> {
        Some(match n {
            0x00 => Self::Log,
            0x01 => Self::Yield,
            0x02 => Self::Exit,
            0x03 => Self::Sleep,
            0x04 => Self::ClockMonotonic,
            0x10 => Self::ChannelCreate,
            0x11 => Self::ChannelSend,
            0x12 => Self::ChannelRecv,
            0x13 => Self::ChannelCall,
            0x15 => Self::ChannelCallStart,
            0x20 => Self::HandleClose,
            0x21 => Self::HandleRestrict,
            0x22 => Self::HandleInspect,
            0x30 => Self::MemoryMap,
            0x31 => Self::MemoryUnmap,
            0x40 => Self::ProcessCreate,
            0x41 => Self::ProcessTerminate,
            0x23 => Self::HandleRevoke,
            0x50 => Self::ServiceConnect,
            0x51 => Self::SystemInfo,
            0x60 => Self::MandateQuery,
            0x80 => Self::DeviceInfo,
            0x81 => Self::DeviceConfigRead,
            0x82 => Self::DeviceMap,
            0x83 => Self::DmaAlloc,
            0x84 => Self::SecRead,
            0x85 => Self::SecSubscribe,
            0x86 => Self::SecAppend,
            0x87 => Self::SecCheckpoint,
            0x88 => Self::Contain,
            0x89 => Self::ContainRelease,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numerele_sunt_unice_si_reversibile() {
        for (i, a) in Syscall::ALL.iter().enumerate() {
            assert_eq!(Syscall::from_number(a.number()), Some(*a));
            for b in &Syscall::ALL[i + 1..] {
                assert_ne!(a.number(), b.number());
            }
        }
    }

    #[test]
    fn numerele_necunoscute_sunt_respinse() {
        for n in [
            0x05,
            0x0f,
            0x14,
            0x24,
            0x32,
            0x42,
            0x52,
            0x61,
            0x7f,
            // 0x84–0x89 sunt alocate din v0.5 (ADR-0012); `ProcInspect` (0x8A) nu e implementat.
            0x8a,
            0x8b,
            u64::MAX,
        ] {
            assert_eq!(Syscall::from_number(n), None);
        }
    }
}
