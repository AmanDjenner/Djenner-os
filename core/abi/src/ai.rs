//! Protocolul IPC al serviciului `ai` și vocabularul acțiunilor agenților (ADR-0011).
//!
//! Cererile sunt apeluri (`ChannelCall`); la eroare, răspunsul are `ERROR` și explicația
//! în română. O conversație e identificată prin (PID pus de kernel, număr): un proces nu
//! poate folosi conversația altuia.

use crate::ipc::label::SERVICE_BASE;

/// Mesaj în conversație: cerere `conv:u32 max_tokens:u16 mod:u8` + text; răspuns
/// `conv:u32` + textul modelului. `conv` = 0 deschide o conversație nouă.
pub const CHAT: u32 = SERVICE_BASE + 0x20;
/// Instrucțiunile de sistem ale conversației: cerere `conv:u32` + text; răspuns `conv:u32`.
pub const SYSTEM: u32 = SERVICE_BASE + 0x21;
/// Închide conversația: cerere `conv:u32`.
pub const CLOSE: u32 = SERVICE_BASE + 0x22;
/// Starea serviciului și a modelului (text).
pub const STATUS: u32 = SERVICE_BASE + 0x23;
/// Configurarea adresei modelului: `port:u16` + numele gazdei. Acceptată doar de la
/// kernel (expeditor 0, comanda de consolă `ai model`).
pub const CONFIG: u32 = SERVICE_BASE + 0x24;

/// Modul `CHAT`: text liber.
pub const MODE_TEXT: u8 = 0;
/// Modul `CHAT`: modelul trebuie să răspundă cu un pas JSON conform [`step_schema`].
pub const MODE_STEP: u8 = 1;

/// Acțiunile pe care un agent le poate cere modelului să le aleagă. Fiecare e executată
/// de runtime prin syscall-uri / IPC și verificată de kernel față de mandat.
pub const ACTIONS: [(&str, &str); 9] = [
    (
        "stare_sistem",
        "citește statisticile sistemului (cere domeniul „servicii”)",
    ),
    (
        "jurnal",
        "scrie argumentul în jurnalul sistemului, prin serviciul log",
    ),
    (
        "memorie",
        "alocă și eliberează argumentul (KiB) de memorie de lucru",
    ),
    (
        "ping",
        "verifică o adresă din rețeaua laboratorului (cere domeniul „rețea”)",
    ),
    (
        "dns",
        "rezolvă un nume în rețeaua laboratorului (cere domeniul „rețea”)",
    ),
    (
        "delega",
        "trimite o sub-sarcină unui sub-agent DACP cu sub-mandat mai restrâns; argument: \
         „memorie <KiB>”, „mandat” sau „stare” (cere delegare)",
    ),
    (
        "opreste_subagent",
        "oprește sub-agentul (ireversibil: în regim standard cere aprobare)",
    ),
    ("mandat", "citește propriul mandat și consumul lui"),
    (
        "gata",
        "sarcina e încheiată; argumentul este raportul final, în română",
    ),
];

/// `true` dacă `name` este o acțiune cunoscută.
pub fn is_action(name: &str) -> bool {
    ACTIONS.iter().any(|(a, _)| *a == name)
}

/// Schema JSON a unui pas (`MODE_STEP`): `{"gand": text, "actiune": una din ACTIONS,
/// "argument": text}`. llama.cpp o impune la generare.
pub fn step_schema(out: &mut impl core::fmt::Write) -> core::fmt::Result {
    out.write_str(
        "{\"type\":\"object\",\"properties\":{\"gand\":{\"type\":\"string\"},\
         \"actiune\":{\"type\":\"string\",\"enum\":[",
    )?;
    for (i, (a, _)) in ACTIONS.iter().enumerate() {
        if i > 0 {
            out.write_str(",")?;
        }
        write!(out, "\"{a}\"")?;
    }
    out.write_str(
        "]},\"argument\":{\"type\":\"string\"}},\
         \"required\":[\"gand\",\"actiune\",\"argument\"]}",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actiunile_sunt_unice_si_schema_le_contine() {
        for (i, (a, _)) in ACTIONS.iter().enumerate() {
            assert!(ACTIONS[i + 1..].iter().all(|(b, _)| a != b));
            assert!(is_action(a));
        }
        assert!(!is_action("modifica_mandat") && !is_action(""));
        let mut text = std::string::String::new();
        step_schema(&mut text).unwrap();
        for (a, _) in ACTIONS {
            assert!(text.contains(&["\"", a, "\""].concat()));
        }
        assert!(text.starts_with('{') && text.ends_with('}'));
        let labels = [CHAT, SYSTEM, CLOSE, STATUS, CONFIG];
        for (i, a) in labels.iter().enumerate() {
            assert!(labels[i + 1..].iter().all(|b| a != b));
            assert!(*a >= SERVICE_BASE + 0x20 && *a < SERVICE_BASE + 0x30);
        }
    }
}
