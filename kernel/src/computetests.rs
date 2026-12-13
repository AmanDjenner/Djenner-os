//! Testele v0.4 ale abstracției de calcul AI (T3, ADR-0015): backend-urile raportate de
//! serviciul `ai`, inferența fără stare prin `AIRequest`/`AIResponse` cu modelul real din
//! laborator, refuzul GPU obligatoriu și plasarea pe noduri.

use crate::aitests::plain;
use crate::tests::Test;
use crate::{cluster, klog, services};
use alloc::string::String;
use djenner_abi::cluster::PlaceError;
use djenner_abi::compute::{
    AIResponse, BackendKind, BackendStatus, INFER, Location, Mode, Outcome, Params, Role,
    encode_request,
};

/// Trimite o cerere `INFER`; întoarce (rezultat, backend, fallback, furnizor, nod, text).
fn infer(
    prefer: Option<BackendKind>,
    required: bool,
    question: &str,
) -> Result<(Outcome, BackendKind, bool, String, String, String), String> {
    let p = Params {
        mode: Mode::Text,
        prefer,
        required,
        max_tokens: 24,
        temperature_milli: 0,
        deadline_ms: 120_000,
    };
    let msgs = [
        (
            Role::System,
            "Răspunzi în limba română, cu un singur cuvânt, fără punctuație.",
        ),
        (Role::User, question),
    ];
    let mut b = [0u8; 512];
    let n = encode_request(&p, &msgs, &mut b).map_err(|_| String::from("codificare"))?;
    let r = services::call_bytes("ai", INFER, &b[..n])?;
    let d = AIResponse::decode(&r).map_err(|_| String::from("AIResponse invalid"))?;
    Ok((
        d.outcome,
        d.backend,
        d.fallback,
        d.provider.into(),
        d.node.into(),
        d.text.into(),
    ))
}

pub static TESTS: &[Test] = &[
    Test {
        id: "CMP-01",
        name: "backend-uri raportate onest: CPU nativ verificat (fără model), HTTP CPU la distanță, GPU/NPU neimplementate",
        run: |_| {
            let list = cluster::backends().map_err(|_| "BACKENDS a eșuat")?;
            for b in &list {
                klog!(
                    Info,
                    Services,
                    "CMP-01: {} {} verificat={} {} @{} — {}",
                    b.kind.name(),
                    b.status.ro(),
                    b.verified,
                    b.provider,
                    b.node,
                    b.detail
                );
            }
            let native = list
                .iter()
                .find(|b| b.provider == "cpu-nativ")
                .ok_or("backend-ul CPU nativ lipsește")?;
            if !native.detail.contains("nuclee int8 verificate")
                || native.status != BackendStatus::NotImplemented
            {
                return Err("autotestul nucleelor int8 a eșuat în inelul 3 sau starea e greșită");
            }
            let http = list
                .iter()
                .find(|b| b.provider == "openai-compat-http")
                .ok_or("furnizorul HTTP lipsește")?;
            if !(http.kind == BackendKind::Cpu
                && http.location == Location::Remote
                && http.status == BackendStatus::Available
                && http.verified)
            {
                return Err("furnizorul HTTP (CPU la distanță) nu este disponibil");
            }
            for k in [BackendKind::Gpu, BackendKind::Npu] {
                let b = list
                    .iter()
                    .find(|b| b.kind == k)
                    .ok_or("GPU/NPU lipsesc din listă")?;
                if b.status != BackendStatus::NotImplemented || b.verified {
                    return Err("un GPU/NPU este raportat fără implementare reală");
                }
            }
            Ok(())
        },
    },
    Test {
        id: "CMP-02",
        name: "INFER prin API-ul intern: răspuns real pe CPU; GPU preferat → CPU; GPU obligatoriu → refuz; cerere invalidă",
        run: |_| {
            let q = "Care este capitala Franței?";
            let (o, k, fb, prov, node, text) =
                infer(None, false, q).map_err(|_| "INFER a eșuat")?;
            klog!(
                Info,
                Services,
                "CMP-02: {prov}@{node} ({}): {text}",
                k.name()
            );
            if o != Outcome::Ok || k != BackendKind::Cpu || fb || prov != "openai-compat-http" {
                return Err("cererea simplă nu a fost servită de backend-ul CPU");
            }
            if !plain(&text).contains("paris") {
                return Err("răspunsul modelului este greșit");
            }
            let (o, k, fb, _, _, _) =
                infer(Some(BackendKind::Gpu), false, q).map_err(|_| "INFER a eșuat")?;
            if o != Outcome::Ok || k != BackendKind::Cpu || !fb {
                return Err("GPU preferat nu a căzut pe CPU (sau căderea nu e marcată)");
            }
            let (o, k, _, _, _, why) =
                infer(Some(BackendKind::Gpu), true, q).map_err(|_| "INFER a eșuat")?;
            klog!(Info, Services, "CMP-02: GPU obligatoriu → {why}");
            if o != Outcome::Refused || k != BackendKind::Gpu || !why.contains("nu se simulează") {
                return Err("GPU obligatoriu nu a fost refuzat explicit");
            }
            if services::call_bytes("ai", INFER, &[9, 9, 9]).is_ok() {
                return Err("o cerere AIRequest invalidă a fost acceptată");
            }
            Ok(())
        },
    },
    Test {
        id: "CMP-03",
        name: "registrul nodurilor: agent local, inferență pe nodul llm, GPU obligatoriu refuzat, nod eliminat fără kernel",
        run: |_| {
            let list = cluster::backends().map_err(|_| "BACKENDS a eșuat")?;
            let mut rm = cluster::registry(&list);
            if rm.nodes().len() < 2 {
                return Err("nodul de inferență al laboratorului lipsește din registru");
            }
            let d = cluster::demo_demands();
            let agent = rm
                .place(0, d[0].1)
                .map_err(|_| "agentul nu a fost plasat")?;
            let any = rm
                .place(1, d[1].1)
                .map_err(|_| "inferența nu a fost plasată")?;
            let pref = rm
                .place(2, d[2].1)
                .map_err(|_| "GPU preferat nu a fost plasat")?;
            let req = rm.place(3, d[3].1);
            if agent.node != 0 {
                return Err("un agent a fost plasat pe un nod la distanță");
            }
            if any.node == 0 || !pref.fallback || pref.backend != BackendKind::Cpu {
                return Err("inferența nu a mers pe nodul llm sau căderea pe CPU lipsește");
            }
            if req != Err(PlaceError::RequiredUnavailable(BackendKind::Gpu)) {
                return Err("GPU obligatoriu nu a fost refuzat");
            }
            let moved = rm
                .remove_node(any.node)
                .map_err(|_| "nodul nu a putut fi eliminat")?;
            if !moved
                .iter()
                .any(|(k, r)| *k == 1 && *r == Err(PlaceError::NoNode))
            {
                return Err("sarcinile nodului eliminat nu au fost replasate");
            }
            if rm.placement(0).and_then(|r| r.ok()).map(|p| p.node) != Some(0) {
                return Err("eliminarea nodului a afectat agentul local");
            }
            Ok(())
        },
    },
];
