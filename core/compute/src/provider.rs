//! `InferenceProvider` și `Router` (ADR-0015 §2).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::compute::{AIRequest, BackendKind, BackendStatus, Location};

/// Descrierea unui furnizor (varianta cu date proprii a `BackendInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderInfo {
    pub kind: BackendKind,
    pub status: BackendStatus,
    /// Implementat și testat în condiții reale.
    pub verified: bool,
    pub location: Location,
    pub provider: String,
    pub node: String,
    pub detail: String,
}

impl ProviderInfo {
    /// Poate servi cereri acum.
    pub fn usable(&self) -> bool {
        self.status == BackendStatus::Available && self.verified
    }
}

/// Rezultatul unei inferențe reușite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inference {
    pub text: String,
    pub elapsed_ms: u32,
}

/// De ce a eșuat un furnizor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InferError {
    /// Furnizorul nu poate face inferență (ex. niciun model nativ).
    NotImplemented(String),
    /// Furnizorul există, dar nu a putut răspunde acum (rețea, timp expirat).
    Failed(String),
}

/// Un furnizor de inferență: orice motor (server compatibil OpenAI, nativ, viitor GPU).
pub trait InferenceProvider {
    /// Descrierea și starea curentă.
    fn info(&self) -> ProviderInfo;
    /// O cerere fără stare.
    fn infer(&mut self, req: &AIRequest<'_>) -> Result<Inference, InferError>;
}

/// De ce a fost refuzată sau a eșuat rutarea.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    /// Backend-ul obligatoriu nu există implementat și verificat: refuz, nu simulare.
    RequiredUnavailable(BackendKind),
    /// Niciun furnizor utilizabil.
    NoProvider,
    /// Toți candidații au eșuat; ultimul motiv.
    AllFailed(String),
}

impl RouteError {
    /// Explicația în română.
    pub fn ro(&self) -> String {
        match self {
            Self::RequiredUnavailable(k) => alloc::format!(
                "{} obligatoriu, dar nu există un backend {} implementat și verificat; cererea \
                 este refuzată (nu se simulează)",
                k.name(),
                k.name()
            ),
            Self::NoProvider => "niciun backend de inferență utilizabil".into(),
            Self::AllFailed(why) => alloc::format!("toate backend-urile au eșuat: {why}"),
        }
    }
}

/// Ordinea candidaților pentru o cerere: `(index, fallback)`. Doar furnizorii utilizabili.
/// Preferatul întâi; apoi, dacă nu e obligatoriu, CPU (local înaintea celor la distanță).
pub fn candidates(
    infos: &[ProviderInfo],
    prefer: Option<BackendKind>,
    required: bool,
) -> Result<Vec<(usize, bool)>, RouteError> {
    let pick = |k: BackendKind| {
        let mut v: Vec<usize> = (0..infos.len())
            .filter(|&i| infos[i].kind == k && infos[i].usable())
            .collect();
        v.sort_by_key(|&i| infos[i].location as u8);
        v
    };
    let mut out: Vec<(usize, bool)> = Vec::new();
    if let Some(k) = prefer {
        out.extend(pick(k).into_iter().map(|i| (i, false)));
        if required {
            return if out.is_empty() {
                Err(RouteError::RequiredUnavailable(k))
            } else {
                Ok(out)
            };
        }
    }
    let fallback = prefer.is_some_and(|k| k != BackendKind::Cpu);
    for i in pick(BackendKind::Cpu) {
        if !out.iter().any(|(j, _)| *j == i) {
            out.push((i, fallback));
        }
    }
    if out.is_empty() {
        return Err(RouteError::NoProvider);
    }
    Ok(out)
}

/// Rezultatul rutat: răspunsul, furnizorul care a răspuns și dacă a fost o cădere pe CPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routed {
    pub inference: Inference,
    pub provider: ProviderInfo,
    pub fallback: bool,
}

/// Ruterul: încearcă candidații în ordine; un furnizor eșuat lasă locul următorului.
#[derive(Default)]
pub struct Router {
    providers: Vec<Box<dyn InferenceProvider>>,
}

impl Router {
    /// Ruter gol.
    pub fn new() -> Self {
        Self::default()
    }
    /// Adaugă un furnizor.
    pub fn add(&mut self, p: Box<dyn InferenceProvider>) {
        self.providers.push(p);
    }
    /// Descrierile tuturor furnizorilor.
    pub fn infos(&self) -> Vec<ProviderInfo> {
        self.providers.iter().map(|p| p.info()).collect()
    }
    /// Furnizorul `i` (pentru actualizarea stării).
    pub fn get_mut(&mut self, i: usize) -> Option<&mut Box<dyn InferenceProvider>> {
        self.providers.get_mut(i)
    }
    /// Servește o cerere.
    pub fn infer(&mut self, req: &AIRequest<'_>) -> Result<Routed, RouteError> {
        let infos = self.infos();
        let order = candidates(&infos, req.params.prefer, req.params.required)?;
        let mut last = String::new();
        for (i, fallback) in order {
            match self.providers[i].infer(req) {
                Ok(inference) => {
                    return Ok(Routed {
                        inference,
                        provider: self.providers[i].info(),
                        fallback,
                    });
                }
                Err(InferError::Failed(w) | InferError::NotImplemented(w)) => {
                    last = alloc::format!("{}: {w}", infos[i].provider);
                }
            }
        }
        Err(RouteError::AllFailed(last))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use djenner_abi::compute::{Mode, Params, Role, encode_request};

    struct Mock {
        info: ProviderInfo,
        reply: Result<&'static str, InferError>,
        calls: usize,
    }

    impl InferenceProvider for Mock {
        fn info(&self) -> ProviderInfo {
            self.info.clone()
        }
        fn infer(&mut self, _: &AIRequest<'_>) -> Result<Inference, InferError> {
            self.calls += 1;
            self.reply.clone().map(|t| Inference {
                text: t.to_string(),
                elapsed_ms: 1,
            })
        }
    }

    fn mock(
        kind: BackendKind,
        status: BackendStatus,
        verified: bool,
        location: Location,
        name: &str,
        reply: Result<&'static str, InferError>,
    ) -> Box<Mock> {
        Box::new(Mock {
            info: ProviderInfo {
                kind,
                status,
                verified,
                location,
                provider: name.into(),
                node: "n".into(),
                detail: String::new(),
            },
            reply,
            calls: 0,
        })
    }

    fn request(prefer: Option<BackendKind>, required: bool, buf: &mut [u8]) -> usize {
        let p = Params {
            mode: Mode::Text,
            prefer,
            required,
            max_tokens: 16,
            temperature_milli: 0,
            deadline_ms: 1000,
        };
        encode_request(&p, &[(Role::User, "salut")], buf).unwrap()
    }

    fn router() -> Router {
        use BackendKind::*;
        use BackendStatus::*;
        let mut r = Router::new();
        // GPU raportat, dar neverificat: nu trebuie folosit niciodată.
        r.add(mock(
            Gpu,
            Available,
            false,
            Location::Local,
            "gpu-fals",
            Ok("simulat"),
        ));
        r.add(mock(
            Cpu,
            NotImplemented,
            false,
            Location::Local,
            "cpu-nativ",
            Err(InferError::NotImplemented("fără model".into())),
        ));
        r.add(mock(
            Cpu,
            Available,
            true,
            Location::Remote,
            "http-1",
            Err(InferError::Failed("timp expirat".into())),
        ));
        r.add(mock(
            Cpu,
            Available,
            true,
            Location::Remote,
            "http-2",
            Ok("Paris"),
        ));
        r
    }

    #[test]
    fn gpu_neverificat_nu_e_folosit_si_obligatoriul_e_refuzat() {
        let mut b = [0u8; 64];
        let mut r = router();
        let n = request(Some(BackendKind::Gpu), true, &mut b);
        let req = AIRequest::decode(&b[..n]).unwrap();
        assert_eq!(
            r.infer(&req),
            Err(RouteError::RequiredUnavailable(BackendKind::Gpu))
        );
        assert!(
            RouteError::RequiredUnavailable(BackendKind::Gpu)
                .ro()
                .contains("nu se simulează")
        );
    }

    #[test]
    fn gpu_preferat_cade_pe_cpu_si_trece_peste_furnizorul_esuat() {
        let mut b = [0u8; 64];
        let mut r = router();
        let n = request(Some(BackendKind::Gpu), false, &mut b);
        let req = AIRequest::decode(&b[..n]).unwrap();
        let out = r.infer(&req).unwrap();
        assert_eq!(out.inference.text, "Paris");
        assert_eq!(out.provider.provider, "http-2");
        assert!(out.fallback);
        // Fără preferință: același furnizor, fără „fallback”.
        let n = request(None, false, &mut b);
        let out = r.infer(&AIRequest::decode(&b[..n]).unwrap()).unwrap();
        assert!(!out.fallback);
    }

    #[test]
    fn ordinea_candidatilor_local_inaintea_celor_la_distanta() {
        use BackendKind::*;
        use BackendStatus::*;
        let info = |loc, name: &str| ProviderInfo {
            kind: Cpu,
            status: Available,
            verified: true,
            location: loc,
            provider: name.into(),
            node: String::new(),
            detail: String::new(),
        };
        let infos = [info(Location::Remote, "r"), info(Location::Local, "l")];
        assert_eq!(
            candidates(&infos, None, false).unwrap(),
            [(1, false), (0, false)]
        );
        assert_eq!(candidates(&[], None, false), Err(RouteError::NoProvider));
        let mut all_fail = Router::new();
        all_fail.add(mock(
            Cpu,
            Available,
            true,
            Location::Remote,
            "x",
            Err(InferError::Failed("jos".into())),
        ));
        let mut b = [0u8; 64];
        let n = request(None, false, &mut b);
        match all_fail.infer(&AIRequest::decode(&b[..n]).unwrap()) {
            Err(RouteError::AllFailed(w)) => assert!(w.contains("x: jos")),
            other => panic!("{other:?}"),
        }
    }
}
