//! Protocolul IPC al serviciului `stocare` (ADR-0013): driverul virtio-blk, sistemul de
//! fișiere DJFS și jurnalul persistent.
//!
//! Spațiul de nume al clientului **nu** apare în cereri: serviciul îl află din legătura
//! `PID → spațiu` trimisă de kernel (`BIND`, expeditor 0). Kernelul (expeditor 0) folosește
//! spațiul `sistem`. Cererile sunt apeluri; la eroare, răspunsul are `ERROR` și explicația.

use crate::ipc::label::SERVICE_BASE;

/// Scriere în etape: `fanioane:u8 lungime_nume:u8 nume` + date. `PUT_FIRST` începe un fișier
/// nou (golește ce era în lucru), `PUT_LAST` îl scrie atomic pe disc, `PUT_APPEND` adaugă
/// la fișierul existent în loc să-l înlocuiască.
pub const PUT: u32 = SERVICE_BASE + 0x30;
/// Citire: `offset:u32 max:u16 lungime_nume:u8 nume` → `mărime_totală:u32` + date.
pub const GET: u32 = SERVICE_BASE + 0x31;
/// Ștergere: numele.
pub const DELETE: u32 = SERVICE_BASE + 0x32;
/// Lista fișierelor proprii: text, câte o linie `nume<TAB>mărime<TAB>partajări`.
pub const LIST: u32 = SERVICE_BASE + 0x33;
/// Partajare de citire: `permite:u8 lungime_nume:u8 nume` + numele agentului destinatar.
pub const SHARE: u32 = SERVICE_BASE + 0x34;
/// Citirea unui fișier partajat: `offset:u32 max:u16 lungime_agent:u8 agent lungime_nume:u8 nume`.
pub const GET_SHARED: u32 = SERVICE_BASE + 0x35;
/// Starea serviciului (text).
pub const STATUS: u32 = SERVICE_BASE + 0x36;
/// Doar de la kernel: `pid:u32` + spațiul de nume (`agent/<nume>` sau [`APARARE_NS`]).
pub const BIND: u32 = SERVICE_BASE + 0x37;
/// Doar de la kernel: un lot de linii de jurnal, repetat `seq:u64 timp:u64 nivel:u8 len:u16 text`.
/// Nivelul [`GAP`] înseamnă linii pierdute (textul spune câte).
pub const JOURNAL: u32 = SERVICE_BASE + 0x38;
/// Doar de la kernel: verificarea completă (lanțul jurnalului + sumele de control) → raport.
pub const VERIFY: u32 = SERVICE_BASE + 0x39;
/// Doar de la kernel: ultimele `n:u16` înregistrări din jurnalul persistent (text).
pub const JOURNAL_TAIL: u32 = SERVICE_BASE + 0x3A;
/// Doar de la kernel: lista fișierelor dintr-un spațiu (text) — `fisiere [agent]`.
pub const LIST_NS: u32 = SERVICE_BASE + 0x3B;
/// Doar de la kernel: capătul copiei persistente a jurnalului de securitate (ADR-0012), verificată
/// la montare → `pornire:u64 seq:u64 capăt:[u8;32] înregistrări:u64 rupt:u8` + explicația
/// rupturii (text, dacă `rupt = 1`; segmentul a fost pus în carantină).
pub const SEC_HEAD: u32 = SERVICE_BASE + 0x3C;
/// Doar de la kernel: înregistrări `SecRecord` (n × 160 o) deja înlănțuite de kernel; adăugate
/// doar dacă continuă lanțul de pe disc.
pub const SEC_APPEND: u32 = SERVICE_BASE + 0x3D;

/// Spațiul serviciului `aparare` (registrul incidentelor): legat de kernel doar de procesul
/// curent al serviciului; legarea unui proces nou îl revocă pe cel vechi.
pub const APARARE_NS: &str = "serviciu/aparare";

/// `PUT`: începutul unui fișier nou.
pub const PUT_FIRST: u8 = 1;
/// `PUT`: ultima bucată (scrierea atomică pe disc).
pub const PUT_LAST: u8 = 2;
/// `PUT`: adăugare la fișierul existent.
pub const PUT_APPEND: u8 = 4;

/// Nivelul special din `JOURNAL` pentru linii pierdute.
pub const GAP: u8 = 0xFF;
/// Nivelul special din `JOURNAL` pentru o pornire a sistemului.
pub const BOOT: u8 = 0xFE;

/// Spațiul de nume al unui agent, din numele mandatului: litere mici, cifre și `-`
/// (restul devin `-`), cel mult 24 de caractere; gol → `m<id>`.
pub fn agent_namespace(mandate_name: &str, mandate_id: u64, out: &mut [u8; 32]) -> usize {
    let mut n = 0;
    for c in b"agent/" {
        out[n] = *c;
        n += 1;
    }
    let start = n;
    for ch in mandate_name.chars() {
        if n - start >= 24 {
            break;
        }
        let c = ch.to_lowercase().next().unwrap_or(ch);
        let b = match c {
            'a'..='z' | '0'..='9' => c as u8,
            'ă' | 'â' => b'a',
            'î' => b'i',
            'ș' | 'ş' => b's',
            'ț' | 'ţ' => b't',
            _ => b'-',
        };
        if b == b'-' && (n == start || out[n - 1] == b'-') {
            continue;
        }
        out[n] = b;
        n += 1;
    }
    while n > start && out[n - 1] == b'-' {
        n -= 1;
    }
    if n == start {
        out[n] = b'm';
        n += 1;
        let mut digits = [0u8; 20];
        let mut d = 0;
        let mut v = mandate_id;
        loop {
            digits[d] = b'0' + (v % 10) as u8;
            d += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while d > 0 && n < out.len() {
            d -= 1;
            out[n] = digits[d];
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ns(name: &str, id: u64) -> std::string::String {
        let mut b = [0u8; 32];
        let n = agent_namespace(name, id, &mut b);
        std::string::String::from_utf8(b[..n].to_vec()).unwrap()
    }

    #[test]
    fn spatiul_agentului_din_numele_mandatului() {
        assert_eq!(ns("demo-ai", 1), "agent/demo-ai");
        assert_eq!(ns("Test AI 1", 1), "agent/test-ai-1");
        assert_eq!(ns("Învățăcel ȘȚ", 1), "agent/invatacel-st");
        assert_eq!(ns("../../sistem", 7), "agent/sistem");
        assert_eq!(ns("///", 42), "agent/m42");
        assert_eq!(ns("", 0), "agent/m0");
        assert_eq!(ns(&"x".repeat(50), 1).len(), 6 + 24);
        assert!(
            [
                PUT,
                GET,
                DELETE,
                LIST,
                SHARE,
                GET_SHARED,
                STATUS,
                BIND,
                JOURNAL,
                VERIFY,
                JOURNAL_TAIL,
                LIST_NS
            ]
            .windows(2)
            .all(|w| w[1] == w[0] + 1)
        );
    }
}
