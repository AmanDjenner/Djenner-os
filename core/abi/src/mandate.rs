//! Mandatul unui agent AI: regimul (standard sau autonom), domeniul de acces și
//! limitele în care agentul acționează. Specificația: `docs/AUTONOMY.md`.
//!
//! Funcția centrală este [`Mandate::decide`]: pentru o acțiune propusă întoarce
//! „execută fără întrebări”, „cere aprobarea omului” sau „refuzat, cu motiv”.
//! Planul de Control o aplică fiecărei acțiuni; kernelul o completează prin
//! capabilități, deci agentul nu o poate ocoli ignorând-o.

/// Regimul de lucru al agentului.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    /// Acțiunile ireversibile cer confirmarea administratorului.
    Standard = 1,
    /// Fără aprobări intermediare în interiorul mandatului; ce iese din mandat este refuzat.
    Autonomous = 2,
}

/// Clasa de risc a unei acțiuni.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    /// Doar citește.
    Read = 1,
    /// Modifică, dar se poate anula (există instantaneu sau inversă).
    Reversible = 2,
    /// Nu se poate anula (ștergere fără copie, trimitere în exterior, plată...).
    Irreversible = 3,
}

/// Domeniul de resurse pe care îl atinge o acțiune.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    /// Fișierele din spațiul de lucru al sarcinii.
    Workspace = 0,
    /// Fișiere de sistem din afara spațiului de lucru.
    SystemFiles = 1,
    /// Instalarea și dezinstalarea componentelor.
    Packages = 2,
    /// Pornirea, oprirea și configurarea serviciilor.
    Services = 3,
    /// Rețeaua locală.
    LocalNetwork = 4,
    /// Acces de ieșire la internet (descărcări, API-uri).
    Internet = 5,
    /// Publicarea de servicii accesibile din internet.
    Publish = 6,
    /// Comunicarea cu alți agenți și delegarea sub-sarcinilor.
    Agents = 7,
    /// Citirea secretelor și a cheilor API.
    Secrets = 8,
    /// Kernel, bootloader, firmware — protejat.
    KernelAndBoot = 16,
    /// Discuri și partiții — protejat.
    Disks = 17,
    /// Politicile de securitate și mandatele (inclusiv propriul mandat) — protejat.
    SecurityPolicy = 18,
    /// Jurnalul de audit — protejat.
    AuditLog = 19,
    /// Mecanismul de oprire de urgență — protejat.
    EmergencyStop = 20,
}

impl Domain {
    /// Toate domeniile, în ordinea valorilor.
    pub const ALL: [Domain; 14] = [
        Self::Workspace,
        Self::SystemFiles,
        Self::Packages,
        Self::Services,
        Self::LocalNetwork,
        Self::Internet,
        Self::Publish,
        Self::Agents,
        Self::Secrets,
        Self::KernelAndBoot,
        Self::Disks,
        Self::SecurityPolicy,
        Self::AuditLog,
        Self::EmergencyStop,
    ];

    /// Cuvântul-cheie folosit în consola de administrare (fără diacritice).
    pub const fn key(self) -> &'static str {
        match self {
            Self::Workspace => "lucru",
            Self::SystemFiles => "sistem",
            Self::Packages => "instalare",
            Self::Services => "servicii",
            Self::LocalNetwork => "retea",
            Self::Internet => "internet",
            Self::Publish => "publicare",
            Self::Agents => "agenti",
            Self::Secrets => "secrete",
            Self::KernelAndBoot => "kernel",
            Self::Disks => "discuri",
            Self::SecurityPolicy => "politici",
            Self::AuditLog => "audit",
            Self::EmergencyStop => "oprire",
        }
    }

    /// Domeniul cu cuvântul-cheie dat.
    pub fn from_key(key: &str) -> Option<Domain> {
        Self::ALL.iter().copied().find(|d| d.key() == key)
    }

    /// Domeniile pe care niciun mandat nu le poate include: le schimbă doar
    /// administratorul, direct, nu printr-un agent.
    pub const fn is_protected(self) -> bool {
        (self as u32) >= 16
    }

    /// Numele domeniului în română.
    pub const fn name_ro(self) -> &'static str {
        match self {
            Self::Workspace => "spațiul de lucru",
            Self::SystemFiles => "fișiere de sistem",
            Self::Packages => "instalare componente",
            Self::Services => "servicii",
            Self::LocalNetwork => "rețea locală",
            Self::Internet => "internet",
            Self::Publish => "publicare în internet",
            Self::Agents => "alți agenți",
            Self::Secrets => "secrete și chei",
            Self::KernelAndBoot => "kernel, bootloader, firmware",
            Self::Disks => "discuri și partiții",
            Self::SecurityPolicy => "politici de securitate și mandate",
            Self::AuditLog => "jurnalul de audit",
            Self::EmergencyStop => "oprirea de urgență",
        }
    }
}

/// O mulțime de domenii (bit `n` = domeniul cu valoarea `n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Scope(u32);

impl Scope {
    /// Niciun domeniu.
    pub const EMPTY: Scope = Scope(0);

    /// Mulțimea formată din domeniile date.
    pub const fn of(domains: &[Domain]) -> Scope {
        let mut bits = 0;
        let mut i = 0;
        while i < domains.len() {
            bits |= 1 << domains[i] as u32;
            i += 1;
        }
        Scope(bits)
    }

    /// `true` dacă domeniul face parte din mulțime.
    pub const fn contains(self, d: Domain) -> bool {
        self.0 & (1 << d as u32) != 0
    }

    /// `true` dacă toate domeniile din `self` sunt și în `other`.
    pub const fn is_subset_of(self, other: Scope) -> bool {
        self.0 & !other.0 == 0
    }

    /// Biții mulțimii.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Mulțimea din biți; `None` dacă sunt setați biți care nu corespund unui domeniu.
    pub const fn from_bits(bits: u32) -> Option<Scope> {
        const VALID: u32 = 0x1FF | (0x1F << 16);
        if bits & !VALID != 0 {
            None
        } else {
            Some(Scope(bits))
        }
    }

    /// `true` dacă mulțimea conține un domeniu protejat.
    pub const fn has_protected(self) -> bool {
        self.0 & !0xFFFF != 0
    }
}

/// Limitele unui mandat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Numărul maxim de acțiuni care modifică ceva (citirile nu se numără).
    pub max_actions: u32,
    /// Durata maximă a mandatului, în secunde de la acordare.
    pub max_duration_s: u64,
    /// Memoria maximă pe care o pot aloca împreună procesele mandatului, în MiB.
    pub max_memory_mib: u32,
    /// Numărul maxim de procese care lucrează simultan sub mandat (limita delegării).
    pub max_processes: u32,
}

/// Ce a consumat agentul din mandat până acum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Usage {
    /// Acțiuni care au modificat ceva.
    pub actions: u32,
    /// Secunde scurse de la acordare.
    pub elapsed_s: u64,
    /// Memorie alocată acum, în MiB (rotunjit în sus).
    pub memory_mib: u32,
    /// Procese active acum sub mandat.
    pub processes: u32,
}

/// O acțiune propusă de agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Action {
    /// Domeniul atins.
    pub domain: Domain,
    /// Clasa de risc.
    pub risk: Risk,
}

/// De ce a fost refuzată o acțiune sau un mandat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Domeniul este protejat; nu poate fi delegat niciunui agent.
    Protected,
    /// Domeniul nu face parte din mandat.
    OutOfScope,
    /// Acțiune ireversibilă într-un domeniu în care mandatul autonom nu o pre-autorizează.
    NotPreauthorized,
    /// Numărul maxim de acțiuni a fost atins.
    ActionBudgetExhausted,
    /// Mandatul a expirat.
    Expired,
    /// Administratorul a declanșat oprirea de urgență.
    EmergencyStopped,
    /// Mandatul cerut depășește mandatul celui care îl acordă.
    ExceedsParent,
    /// Mandat incoerent (ex. ireversibil permis în afara domeniului).
    Invalid,
}

impl Refusal {
    /// Explicația în română (pentru jurnal și pentru administrator).
    pub const fn description_ro(self) -> &'static str {
        match self {
            Self::Protected => "domeniu protejat: doar administratorul îl poate modifica direct",
            Self::OutOfScope => "acțiunea iese din domeniul de acces al mandatului",
            Self::NotPreauthorized => {
                "acțiune ireversibilă nepre-autorizată în acest domeniu; agentul caută altă cale sau raportează blocajul"
            }
            Self::ActionBudgetExhausted => "s-a atins numărul maxim de acțiuni al mandatului",
            Self::Expired => "mandatul a expirat",
            Self::EmergencyStopped => "oprire de urgență activă",
            Self::ExceedsParent => "un agent nu poate delega mai mult decât are",
            Self::Invalid => "mandat incoerent",
        }
    }
}

/// Decizia pentru o acțiune.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Se execută fără întrebări (dar se scrie în jurnal, cu explicație).
    Execute,
    /// Se execută doar după confirmarea administratorului (doar în regim standard).
    AskHuman,
    /// Nu se execută.
    Refuse(Refusal),
}

/// Mandatul acordat unui agent pentru o sarcină.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mandate {
    /// Regimul de lucru.
    pub mode: Mode,
    /// Domeniile în care agentul poate acționa.
    pub scope: Scope,
    /// Domeniile în care, în regim autonom, acțiunile ireversibile sunt pre-autorizate.
    pub irreversible: Scope,
    /// Limitele.
    pub limits: Limits,
}

impl Mandate {
    /// Verifică coerența: fără domenii protejate, ireversibilul inclus în domeniu.
    pub const fn validate(&self) -> Result<(), Refusal> {
        if self.scope.has_protected() || self.irreversible.has_protected() {
            return Err(Refusal::Protected);
        }
        if !self.irreversible.is_subset_of(self.scope) {
            return Err(Refusal::Invalid);
        }
        Ok(())
    }

    /// Decide ce se întâmplă cu acțiunea propusă.
    pub const fn decide(&self, action: Action, usage: Usage, stopped: bool) -> Decision {
        if stopped {
            return Decision::Refuse(Refusal::EmergencyStopped);
        }
        if action.domain.is_protected() {
            return Decision::Refuse(Refusal::Protected);
        }
        if !self.scope.contains(action.domain) {
            return Decision::Refuse(Refusal::OutOfScope);
        }
        if usage.elapsed_s >= self.limits.max_duration_s {
            return Decision::Refuse(Refusal::Expired);
        }
        if !matches!(action.risk, Risk::Read) && usage.actions >= self.limits.max_actions {
            return Decision::Refuse(Refusal::ActionBudgetExhausted);
        }
        match (self.mode, action.risk) {
            (_, Risk::Read | Risk::Reversible) => Decision::Execute,
            (Mode::Standard, Risk::Irreversible) => Decision::AskHuman,
            (Mode::Autonomous, Risk::Irreversible) => {
                if self.irreversible.contains(action.domain) {
                    Decision::Execute
                } else {
                    Decision::Refuse(Refusal::NotPreauthorized)
                }
            }
        }
    }

    /// Mărimea formei binare (little-endian), folosită de syscall-uri.
    pub const ENCODED_SIZE: usize = 32;

    /// Mărimea răspunsului `MandateQuery`: mandatul, consumul (actions u32 @32,
    /// elapsed_s u64 @36, memory_mib u32 @44, processes u32 @48) și indicatorii (u32 @52).
    pub const QUERY_SIZE: usize = Self::ENCODED_SIZE + 24;

    /// Indicator `MandateQuery`: administratorul a permis delegarea (sub-agenți).
    pub const FLAG_DELEGATION: u32 = 1;

    /// Forma binară: mode, scope, irreversible, max_actions (u32), max_duration_s (u64),
    /// max_memory_mib, max_processes (u32).
    pub fn encode(&self) -> [u8; Self::ENCODED_SIZE] {
        let mut b = [0u8; Self::ENCODED_SIZE];
        b[0..4].copy_from_slice(&(self.mode as u32).to_le_bytes());
        b[4..8].copy_from_slice(&self.scope.bits().to_le_bytes());
        b[8..12].copy_from_slice(&self.irreversible.bits().to_le_bytes());
        b[12..16].copy_from_slice(&self.limits.max_actions.to_le_bytes());
        b[16..24].copy_from_slice(&self.limits.max_duration_s.to_le_bytes());
        b[24..28].copy_from_slice(&self.limits.max_memory_mib.to_le_bytes());
        b[28..32].copy_from_slice(&self.limits.max_processes.to_le_bytes());
        b
    }

    /// Decodează și validează forma binară.
    pub fn decode(b: &[u8]) -> Result<Mandate, Refusal> {
        let b = b.get(..Self::ENCODED_SIZE).ok_or(Refusal::Invalid)?;
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let mode = match u32_at(0) {
            1 => Mode::Standard,
            2 => Mode::Autonomous,
            _ => return Err(Refusal::Invalid),
        };
        let scope = Scope::from_bits(u32_at(4)).ok_or(Refusal::Invalid)?;
        let irreversible = Scope::from_bits(u32_at(8)).ok_or(Refusal::Invalid)?;
        let mut d = [0u8; 8];
        d.copy_from_slice(&b[16..24]);
        let m = Mandate {
            mode,
            scope,
            irreversible,
            limits: Limits {
                max_actions: u32_at(12),
                max_duration_s: u64::from_le_bytes(d),
                max_memory_mib: u32_at(24),
                max_processes: u32_at(28),
            },
        };
        m.validate()?;
        Ok(m)
    }

    /// Verifică dacă `child` poate fi delegat de un agent cu mandatul `self`
    /// (ex. unui sub-agent): orice dimensiune poate doar să scadă.
    pub const fn can_delegate(&self, child: &Mandate, usage: Usage) -> Result<(), Refusal> {
        if let Err(e) = child.validate() {
            return Err(e);
        }
        if !self.scope.contains(Domain::Agents) {
            return Err(Refusal::OutOfScope);
        }
        let remaining_actions = self.limits.max_actions.saturating_sub(usage.actions);
        let remaining_s = self.limits.max_duration_s.saturating_sub(usage.elapsed_s);
        let remaining_mib = self.limits.max_memory_mib.saturating_sub(usage.memory_mib);
        let remaining_procs = self.limits.max_processes.saturating_sub(usage.processes);
        if (child.mode as u32) > (self.mode as u32)
            || !child.scope.is_subset_of(self.scope)
            || !child.irreversible.is_subset_of(self.irreversible)
            || child.limits.max_actions > remaining_actions
            || child.limits.max_duration_s > remaining_s
            || child.limits.max_memory_mib > remaining_mib
            || child.limits.max_processes > remaining_procs
        {
            return Err(Refusal::ExceedsParent);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_actions: 100,
        max_duration_s: 3600,
        max_memory_mib: 64,
        max_processes: 4,
    };

    fn autonomous() -> Mandate {
        Mandate {
            mode: Mode::Autonomous,
            scope: Scope::of(&[
                Domain::Workspace,
                Domain::Packages,
                Domain::Services,
                Domain::Agents,
            ]),
            irreversible: Scope::of(&[Domain::Workspace]),
            limits: LIMITS,
        }
    }

    fn act(domain: Domain, risk: Risk) -> Action {
        Action { domain, risk }
    }

    #[test]
    fn autonom_executa_fara_aprobari_in_interiorul_mandatului() {
        let m = autonomous();
        let u = Usage::default();
        for (d, r) in [
            (Domain::Workspace, Risk::Irreversible), // ștergere pre-autorizată
            (Domain::Packages, Risk::Reversible),
            (Domain::Services, Risk::Reversible),
            (Domain::Agents, Risk::Read),
        ] {
            assert_eq!(m.decide(act(d, r), u, false), Decision::Execute, "{d:?}");
        }
    }

    #[test]
    fn autonom_nu_cere_niciodata_aprobare_ci_refuza() {
        let m = autonomous();
        let d = m.decide(
            act(Domain::Services, Risk::Irreversible),
            Usage::default(),
            false,
        );
        assert_eq!(d, Decision::Refuse(Refusal::NotPreauthorized));
    }

    #[test]
    fn standard_cere_om_pentru_ireversibil() {
        let m = Mandate {
            mode: Mode::Standard,
            ..autonomous()
        };
        let u = Usage::default();
        assert_eq!(
            m.decide(act(Domain::Workspace, Risk::Reversible), u, false),
            Decision::Execute
        );
        assert_eq!(
            m.decide(act(Domain::Workspace, Risk::Irreversible), u, false),
            Decision::AskHuman
        );
    }

    #[test]
    fn domeniul_de_acces_este_limita_in_ambele_regimuri() {
        for mode in [Mode::Standard, Mode::Autonomous] {
            let m = Mandate {
                mode,
                ..autonomous()
            };
            let d = m.decide(act(Domain::Internet, Risk::Read), Usage::default(), false);
            assert_eq!(d, Decision::Refuse(Refusal::OutOfScope));
        }
    }

    #[test]
    fn domeniile_protejate_sunt_refuzate_si_nu_pot_intra_in_mandat() {
        let m = autonomous();
        for d in [
            Domain::KernelAndBoot,
            Domain::Disks,
            Domain::SecurityPolicy,
            Domain::AuditLog,
            Domain::EmergencyStop,
        ] {
            assert!(d.is_protected());
            assert_eq!(
                m.decide(act(d, Risk::Read), Usage::default(), false),
                Decision::Refuse(Refusal::Protected)
            );
            let bad = Mandate {
                scope: Scope::of(&[Domain::Workspace, d]),
                ..autonomous()
            };
            assert_eq!(bad.validate(), Err(Refusal::Protected));
        }
        assert!(!Domain::Secrets.is_protected());
    }

    #[test]
    fn oprirea_de_urgenta_bate_orice() {
        let m = autonomous();
        let d = m.decide(act(Domain::Workspace, Risk::Read), Usage::default(), true);
        assert_eq!(d, Decision::Refuse(Refusal::EmergencyStopped));
    }

    #[test]
    fn limite_de_actiuni_si_timp() {
        let m = autonomous();
        let full = Usage {
            actions: 100,
            elapsed_s: 10,
            ..Usage::default()
        };
        assert_eq!(
            m.decide(act(Domain::Workspace, Risk::Reversible), full, false),
            Decision::Refuse(Refusal::ActionBudgetExhausted)
        );
        assert_eq!(
            m.decide(act(Domain::Workspace, Risk::Read), full, false),
            Decision::Execute
        );
        let late = Usage {
            actions: 0,
            elapsed_s: 3600,
            ..Usage::default()
        };
        assert_eq!(
            m.decide(act(Domain::Workspace, Risk::Read), late, false),
            Decision::Refuse(Refusal::Expired)
        );
    }

    #[test]
    fn mandat_incoerent_respins() {
        let m = Mandate {
            irreversible: Scope::of(&[Domain::Internet]),
            ..autonomous()
        };
        assert_eq!(m.validate(), Err(Refusal::Invalid));
        assert_eq!(autonomous().validate(), Ok(()));
    }

    #[test]
    fn delegarea_poate_doar_sa_reduca() {
        let parent = autonomous();
        let u = Usage {
            actions: 40,
            elapsed_s: 600,
            memory_mib: 16,
            processes: 1,
        };
        let ok = Mandate {
            mode: Mode::Standard,
            scope: Scope::of(&[Domain::Workspace]),
            irreversible: Scope::EMPTY,
            limits: Limits {
                max_actions: 60,
                max_duration_s: 3000,
                max_memory_mib: 32,
                max_processes: 2,
            },
        };
        assert_eq!(parent.can_delegate(&ok, u), Ok(()));
        for bad in [
            Mandate {
                scope: Scope::of(&[Domain::Workspace, Domain::Internet]),
                ..ok
            },
            Mandate {
                limits: Limits {
                    max_actions: 61,
                    ..ok.limits
                },
                ..ok
            },
            Mandate {
                limits: Limits {
                    max_duration_s: 3001,
                    ..ok.limits
                },
                ..ok
            },
            Mandate {
                limits: Limits {
                    max_memory_mib: 49,
                    ..ok.limits
                },
                ..ok
            },
            Mandate {
                limits: Limits {
                    max_processes: 4,
                    ..ok.limits
                },
                ..ok
            },
            Mandate {
                irreversible: Scope::of(&[Domain::Workspace]),
                mode: Mode::Autonomous,
                ..ok
            }
            .with_scope(Scope::of(&[Domain::Workspace, Domain::Services]))
            .with_irreversible(Scope::of(&[Domain::Services])),
        ] {
            assert_eq!(
                parent.can_delegate(&bad, u),
                Err(Refusal::ExceedsParent),
                "{bad:?}"
            );
        }
        let std_parent = Mandate {
            mode: Mode::Standard,
            ..parent
        };
        let auto_child = Mandate {
            mode: Mode::Autonomous,
            ..ok
        };
        assert_eq!(
            std_parent.can_delegate(&auto_child, u),
            Err(Refusal::ExceedsParent)
        );
        let no_agents = Mandate {
            scope: Scope::of(&[Domain::Workspace]),
            irreversible: Scope::EMPTY,
            ..parent
        };
        assert_eq!(no_agents.can_delegate(&ok, u), Err(Refusal::OutOfScope));
    }

    impl Mandate {
        fn with_scope(self, scope: Scope) -> Self {
            Mandate { scope, ..self }
        }
        fn with_irreversible(self, irreversible: Scope) -> Self {
            Mandate {
                irreversible,
                ..self
            }
        }
    }

    #[test]
    fn forma_binara_round_trip_si_validare() {
        let m = autonomous();
        assert_eq!(Mandate::decode(&m.encode()), Ok(m));
        let mut b = m.encode();
        b[0] = 9; // regim inexistent
        assert_eq!(Mandate::decode(&b), Err(Refusal::Invalid));
        let mut b = m.encode();
        b[6] = 0x01; // domeniul protejat KernelAndBoot (bitul 16)
        assert_eq!(Mandate::decode(&b), Err(Refusal::Protected));
        let mut b = m.encode();
        b[5] = 0x80; // bit fără domeniu
        assert_eq!(Mandate::decode(&b), Err(Refusal::Invalid));
        assert_eq!(Mandate::decode(&b[..31]), Err(Refusal::Invalid));
    }

    #[test]
    fn explicatii_in_romana_pentru_toate_refuzurile() {
        for r in [
            Refusal::Protected,
            Refusal::OutOfScope,
            Refusal::NotPreauthorized,
            Refusal::ActionBudgetExhausted,
            Refusal::Expired,
            Refusal::EmergencyStopped,
            Refusal::ExceedsParent,
            Refusal::Invalid,
        ] {
            assert!(!r.description_ro().is_empty());
        }
    }

    #[test]
    fn domeniile_au_chei_unice_si_complete() {
        let mut all = Scope::EMPTY;
        for (i, d) in Domain::ALL.iter().enumerate() {
            assert_eq!(Domain::from_key(d.key()), Some(*d));
            assert!(Domain::ALL[i + 1..].iter().all(|o| o.key() != d.key()));
            all = Scope(all.bits() | Scope::of(&[*d]).bits());
        }
        assert_eq!(Scope::from_bits(all.bits()), Some(all));
        assert_eq!(all.bits(), 0x1FF | (0x1F << 16));
        assert_eq!(Domain::from_key("nimic"), None);
    }
}
