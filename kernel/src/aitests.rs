//! Testele v0.3 ale comunicării cu modelul de limbaj (T3, ADR-0011). Vorbesc cu modelul
//! real din laborator (`docker compose up -d llm`); nu există niciun model simulat.

use crate::process::{self, Status};
use crate::shell::admin;
use crate::tests::Test;
use crate::usertests::{sleep_ms, wait_reaped};
use crate::{klog, log, mandate, services, time};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::ai;

/// Deschide o conversație cu instrucțiunile date; întoarce numărul ei.
pub(crate) fn open(system: &str) -> Result<u32, String> {
    let mut p = Vec::from(0u32.to_le_bytes());
    p.extend_from_slice(system.as_bytes());
    let r = services::call_bytes("ai", ai::SYSTEM, &p)?;
    r.get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| String::from("răspuns invalid"))
}

/// Un mesaj în conversația `conv`; întoarce textul modelului.
pub(crate) fn chat(conv: u32, max_tokens: u16, mode: u8, text: &str) -> Result<String, String> {
    let mut p = Vec::from(conv.to_le_bytes());
    p.extend_from_slice(&max_tokens.to_le_bytes());
    p.push(mode);
    p.extend_from_slice(text.as_bytes());
    let r = services::call_bytes("ai", ai::CHAT, &p)?;
    if r.len() < 4 {
        return Err(String::from("răspuns invalid"));
    }
    Ok(String::from_utf8_lossy(&r[4..]).into_owned())
}

fn close(conv: u32) -> Result<Vec<u8>, String> {
    services::call_bytes("ai", ai::CLOSE, &conv.to_le_bytes())
}

/// Literele mici, fără diacritice (pentru compararea răspunsurilor modelului).
pub(crate) fn plain(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'ă' | 'â' | 'Ă' | 'Â' => 'a',
            'î' | 'Î' => 'i',
            'ș' | 'ş' | 'Ș' | 'Ş' => 's',
            'ț' | 'ţ' | 'Ț' | 'Ţ' => 't',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// `agent nou` cu răspunsurile date (regim, domenii, sarcină).
fn new_agent(mode: &str, domains: &str, task: &str) -> Result<(u64, u64), &'static str> {
    let answers = [
        "",
        "test-ai",
        "test agent ai",
        mode,
        domains,
        "-",
        "100",
        "300",
        "16",
        "3",
        "nu",
        task,
    ];
    let answers: Vec<&str> = if mode == "autonom" {
        answers.to_vec()
    } else {
        answers.iter().copied().filter(|a| *a != "-").collect()
    };
    let mut it = answers.into_iter();
    let mut ask = |_: &admin::Question| it.next().map(String::from);
    let pid = admin::agent_new(&mut ask, false).map_err(|e| {
        klog!(Error, Services, "agent nou: {e}");
        "agent nou a eșuat"
    })?;
    let m = process::mandate_of(pid).ok_or("agentul nu are mandat")?;
    Ok((pid, m))
}

/// Așteaptă o linie de jurnal care conține `needle` (cel mult `ms`).
fn wait_journal(needle: &str, ms: u64) -> bool {
    let end = time::uptime_ns() + ms * 1_000_000;
    while time::uptime_ns() < end {
        if log::since(0).iter().any(|l| l.3.contains(needle)) {
            return true;
        }
        sleep_ms(200);
    }
    false
}

fn stop(m: u64) {
    let members = mandate::info(m).map(|i| i.members).unwrap_or_default();
    mandate::stop(m, "sfârșitul testului");
    for p in members {
        wait_reaped(p);
    }
}

pub static TESTS: &[Test] = &[
    Test {
        id: "AI-01",
        name: "serviciul ai rulează în inelul 3 și ajunge la modelul local (GET /v1/models)",
        run: |_| {
            let pid = services::pid_of("ai").ok_or("serviciul ai nu rulează")?;
            let (_, text) = services::call("ai", ai::STATUS, &[]).map_err(|_| "STATUS a eșuat")?;
            klog!(Info, Services, "AI-01: {text} (proces {pid})");
            if text.contains("model disponibil") {
                Ok(())
            } else {
                Err("modelul nu este disponibil (porniți: docker compose up -d llm)")
            }
        },
    },
    Test {
        id: "AI-02",
        name: "conversație reală în română: modelul răspunde corect și ține minte contextul",
        run: |_| {
            let conv = open(
                "Ești un asistent. Vorbești exclusiv limba română: toate cuvintele și toate \
                 numele proprii le scrii în forma lor românească. Răspunzi foarte scurt.",
            )
            .map_err(|_| "conversația nu a putut fi deschisă")?;
            let t0 = time::uptime_ns();
            let a = chat(
                conv,
                24,
                ai::MODE_TEXT,
                "Care este capitala României? Un singur cuvânt.",
            )
            .map_err(|e| {
                klog!(Error, Services, "AI-02: {e}");
                "modelul nu a răspuns"
            })?;
            klog!(
                Info,
                Services,
                "AI-02: model → „{a}” în {} ms",
                (time::uptime_ns() - t0) / 1_000_000
            );
            // Faptul verificat: capitala corectă (un model de 3B scrie uneori numele în engleză).
            let correct =
                |t: &str| plain(t).contains("bucuresti") || plain(t).contains("bucharest");
            if !correct(&a) {
                return Err("răspunsul modelului nu este cel corect");
            }
            // Contextul: a doua întrebare se referă la prima.
            let b = chat(
                conv,
                24,
                ai::MODE_TEXT,
                "Repetă exact orașul din răspunsul tău anterior.",
            )
            .map_err(|_| "al doilea mesaj nu a primit răspuns")?;
            klog!(Info, Services, "AI-02: model → „{b}”");
            if !correct(&b) {
                return Err("modelul nu a primit contextul conversației");
            }
            close(conv).map_err(|_| "conversația nu a putut fi închisă")?;
            Ok(())
        },
    },
    Test {
        id: "AI-03",
        name: "pas JSON impus de schemă: modelul alege o acțiune din vocabularul închis",
        run: |_| {
            let conv = open(
                "Ești un agent DJENNER. Răspunzi DOAR cu JSON: {\"gand\",\"actiune\",\"argument\"}.",
            )
            .map_err(|_| "conversația nu a putut fi deschisă")?;
            let a = chat(
                conv,
                120,
                ai::MODE_STEP,
                "Sarcina: verifică dacă serverul llm răspunde la ping. Alege acțiunea potrivită.",
            )
            .map_err(|e| {
                klog!(Error, Services, "AI-03: {e}");
                "modelul nu a răspuns"
            })?;
            klog!(Info, Services, "AI-03: model → {a}");
            let _ = close(conv);
            let action = a
                .split("\"actiune\"")
                .nth(1)
                .and_then(|r| r.split('"').nth(1))
                .ok_or("răspunsul nu conține câmpul „actiune”")?;
            if !ai::is_action(action) {
                return Err("modelul a ales o acțiune din afara vocabularului");
            }
            Ok(())
        },
    },
    Test {
        id: "AI-04",
        name: "conversațiile sunt separate; cereri invalide refuzate; model indisponibil → eroare clară",
        run: |_| {
            // O conversație inexistentă (sau a altui proces) nu poate fi continuată / închisă.
            if chat(424_242, 16, ai::MODE_TEXT, "salut").is_ok() || close(424_242).is_ok() {
                return Err("o conversație străină a fost acceptată");
            }
            for bad in [
                &[1u8, 2][..],
                &[0, 0, 0, 0, 16, 0, 0][..],
                &[0, 0, 0, 0, 16, 0, 0, 0xFF][..],
            ] {
                if services::call_bytes("ai", ai::CHAT, bad).is_ok() {
                    return Err("o cerere invalidă a fost acceptată");
                }
            }
            // Modelul deconectat: o adresă greșită dă o eroare explicită, fără blocare.
            let mut cfg = Vec::from(9u16.to_le_bytes());
            cfg.extend_from_slice(b"llm");
            services::post("ai", ai::CONFIG, &cfg).map_err(|_| "configurarea a eșuat")?;
            let conv = open("test").map_err(|_| "conversația nu a putut fi deschisă")?;
            let r = chat(conv, 16, ai::MODE_TEXT, "salut");
            let mut back = Vec::from(8080u16.to_le_bytes());
            back.extend_from_slice(b"llm");
            services::post("ai", ai::CONFIG, &back).map_err(|_| "restaurarea a eșuat")?;
            let _ = close(conv);
            match r {
                Err(e) if e.contains("nu poate fi contactat") => {
                    klog!(Info, Services, "AI-04: model deconectat → „{e}”");
                }
                Err(e) => {
                    klog!(Error, Services, "AI-04: {e}");
                    return Err("eroarea pentru modelul deconectat nu este cea așteptată");
                }
                Ok(_) => return Err("un model inexistent a „răspuns”"),
            }
            // După restaurare, serviciul funcționează din nou.
            let (_, text) = services::call("ai", ai::STATUS, &[]).map_err(|_| "STATUS a eșuat")?;
            if !text.contains("model disponibil") {
                return Err("serviciul nu și-a revenit după reconfigurare");
            }
            Ok(())
        },
    },
    Test {
        id: "AI-05",
        name: "pierderea rețelei spre model (gazdă care nu răspunde): timeout explicit, fără blocaj",
        run: |_| {
            let mut cfg = Vec::from(8080u16.to_le_bytes());
            cfg.extend_from_slice(b"10.0.2.250");
            services::post("ai", ai::CONFIG, &cfg).map_err(|_| "configurarea a eșuat")?;
            let t0 = time::uptime_ns();
            let conv = open("test").map_err(|_| "conversația nu a putut fi deschisă")?;
            let r = chat(conv, 16, ai::MODE_TEXT, "salut");
            let ms = (time::uptime_ns() - t0) / 1_000_000;
            let mut back = Vec::from(8080u16.to_le_bytes());
            back.extend_from_slice(b"llm");
            services::post("ai", ai::CONFIG, &back).map_err(|_| "restaurarea a eșuat")?;
            let _ = close(conv);
            match r {
                Err(e) => klog!(Info, Services, "AI-05: după {ms} ms → „{e}”"),
                Ok(_) => return Err("o gazdă inexistentă a „răspuns”"),
            }
            if ms > 20_000 {
                return Err("eroarea a venit prea târziu (peste 20 s)");
            }
            let again = open("Răspunzi scurt, în română.")
                .map_err(|_| "conversația nu a putut fi deschisă")?;
            let ok = chat(again, 16, ai::MODE_TEXT, "Spune: gata.");
            let _ = close(again);
            ok.map(|_| ())
                .map_err(|_| "serviciul nu și-a revenit după restabilirea rețelei")
        },
    },
    Test {
        id: "AGT-01",
        name: "agent autonom cu model real: sarcină în română, acțiuni executate prin kernel, raport",
        run: |_| {
            let (pid, m) = new_agent(
                "autonom",
                "lucru,retea",
                "Verifică dacă serverul llm răspunde la ping, apoi încheie cu un raport scurt.",
            )?;
            if !wait_journal("RAPORT (agent_ai", 180_000) {
                stop(m);
                return Err("agentul nu a terminat sarcina în 180 s");
            }
            // Dovada din kernel (nu din textul agentului): verificarea mandatului pentru rețea.
            let kernel_saw = log::since(0).iter().any(|l| {
                l.3.contains(&alloc::format!("agent_ai#{pid}: conectarea la un serviciu"))
                    && l.3.contains("rețea")
                    && l.3.contains("execută")
            });
            let history = admin::agent_command(&alloc::format!("{pid}"), "/istoric", "istoric")
                .map_err(|_| "istoricul nu a putut fi citit")?;
            let executed = history.contains("executată")
                && (history.contains("ping") || history.contains("dns"));
            // Conversație liberă: răspunde modelul, etichetat ca atare.
            let talk = admin::talk(&alloc::format!("{pid} Ce ai verificat? O propoziție."));
            stop(m);
            if !kernel_saw {
                return Err("kernelul nu a verificat nicio acțiune de rețea a agentului");
            }
            if !executed {
                return Err("istoricul nu conține o acțiune de rețea executată");
            }
            match talk {
                Ok(t) if t.starts_with("[model]") && t.chars().count() > 10 => Ok(()),
                Ok(_) => Err("răspunsul conversației nu vine de la model"),
                Err(e) => {
                    klog!(Error, Services, "AGT-01: vorbeste — {e}");
                    Err("agentul nu a răspuns în conversație")
                }
            }
        },
    },
    Test {
        id: "AGT-02",
        name: "mandat fără domeniul rețea: kernelul refuză accesul la model; agentul raportează blocajul",
        run: |_| {
            let (pid, m) = new_agent("standard", "lucru", "Verifică serverul llm.")?;
            let ok = wait_journal("RAPORT DE BLOCAJ (agent_ai)", 10_000);
            let refused = log::since(0).iter().any(|l| {
                l.3.contains(&alloc::format!("agent_ai#{pid}: conectarea la un serviciu"))
                    && l.3.contains("refuz")
            });
            stop(m);
            if !refused {
                return Err("kernelul nu a refuzat conectarea la serviciul ai");
            }
            if !ok {
                return Err("agentul nu a raportat blocajul");
            }
            Ok(())
        },
    },
    Test {
        id: "AGT-03",
        name: "oprirea de urgență în timpul unei cereri către model: agentul oprit, serviciul ai intact",
        run: |_| {
            let (pid, m) = new_agent(
                "autonom",
                "lucru,retea",
                "Scrie în jurnal starea mandatului, apoi verifică serverul llm.",
            )?;
            // Agentul a început deja (a confirmat sarcina): îl oprim în mijlocul lucrului.
            sleep_ms(1500);
            crate::shell::execute(&alloc::format!("opreste {m}"));
            if !matches!(process::status(pid), Some(Status::Killed(_))) {
                return Err("agentul nu a fost oprit");
            }
            wait_reaped(pid);
            // Serviciul ai își termină cererea în curs și rămâne funcțional.
            let (_, text) = services::call("ai", ai::STATUS, &[])
                .map_err(|_| "serviciul ai nu mai răspunde")?;
            if !text.contains("model disponibil") {
                return Err("serviciul ai a fost afectat de oprirea agentului");
            }
            if services::pid_of("ai").and_then(process::status) != Some(Status::Running) {
                return Err("procesul serviciului ai nu mai rulează");
            }
            Ok(())
        },
    },
];
