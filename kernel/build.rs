//! Script de build: scriptul de linkare + generarea fontului din assets/font-djenner.txt.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

fn main() {
    let dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    println!("cargo:rustc-link-arg=-T{}", dir.join("linker.ld").display());
    println!("cargo:rustc-link-arg=-zmax-page-size=4096");
    println!("cargo:rustc-link-arg=-znorelro");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=assets/font-djenner.txt");

    let src = fs::read_to_string(dir.join("assets/font-djenner.txt")).expect("lipsește fontul");
    let mut glyphs: Vec<(char, [u8; 10])> = Vec::new();
    for (n, line) in src.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with(";;") {
            continue;
        }
        let mut tok = line.split_whitespace();
        let name = tok.next().unwrap();
        let ch = if name == "space" {
            ' '
        } else {
            let mut cs = name.chars();
            let c = cs.next().unwrap();
            assert!(
                cs.next().is_none(),
                "linia {}: caracter invalid {name:?}",
                n + 1
            );
            c
        };
        let rows: Vec<&str> = tok.collect();
        assert_eq!(
            rows.len(),
            10,
            "linia {}: glifa {ch:?} are {} rânduri, nu 10",
            n + 1,
            rows.len()
        );
        let mut bits = [0u8; 10];
        for (r, row) in rows.iter().enumerate() {
            assert!(
                row.len() <= 5,
                "linia {}: rândul {r} al glifei {ch:?} e prea lat",
                n + 1
            );
            for (c, px) in row.chars().enumerate() {
                match px {
                    '#' => bits[r] |= 1 << (4 - c),
                    '.' => {}
                    _ => panic!("linia {}: caracter {px:?} în glifa {ch:?}", n + 1),
                }
            }
        }
        assert!(
            !glyphs.iter().any(|(c, _)| *c == ch),
            "glifa {ch:?} e definită de două ori"
        );
        glyphs.push((ch, bits));
    }
    glyphs.sort_by_key(|(c, _)| *c);

    let mut out = String::from(
        "/// Glifele fontului DJENNER, sortate după caracter (generat de build.rs).\n",
    );
    writeln!(
        out,
        "pub static GLYPHS: [(char, [u8; 10]); {}] = [",
        glyphs.len()
    )
    .unwrap();
    for (c, b) in &glyphs {
        writeln!(out, "    ({c:?}, {b:?}),").unwrap();
    }
    out.push_str("];\n");
    fs::write(
        PathBuf::from(env::var("OUT_DIR").unwrap()).join("font.rs"),
        out,
    )
    .unwrap();

    generate_isr_stubs();
    build_user_programs();
}

/// Construiește programele din `user/` (ring 3) și le include în kernel ca
/// „imagine de boot”: `PROGRAMS = [(nume, octeții ELF), ...]`.
fn build_user_programs() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let user = manifest.join("../user");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let target_dir = out.join("user-target");
    println!("cargo:rerun-if-changed={}", user.join("rt").display());
    println!("cargo:rerun-if-changed={}", user.join("programs").display());
    println!(
        "cargo:rerun-if-changed={}",
        user.join("Cargo.toml").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        manifest.join("../core/abi/src").display()
    );
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let status = std::process::Command::new(cargo)
        .current_dir(&user)
        .args(["build", "--release", "--target-dir"])
        .arg(&target_dir)
        // Setările kernelului (code-model=kernel etc.) nu se aplică programelor.
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .status()
        .expect("nu pot porni cargo pentru programele utilizator");
    assert!(status.success(), "programele din user/ nu s-au compilat");

    let mut names: Vec<String> = fs::read_dir(user.join("programs/src/bin"))
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            (p.extension()? == "rs").then(|| p.file_stem()?.to_str().map(String::from))?
        })
        .collect();
    names.sort();
    let bin_dir = target_dir.join("x86_64-unknown-none/release");
    let mut s = String::from(
        "// Generat de build.rs — nu editați.\npub static PROGRAMS: &[(&str, &[u8])] = &[\n",
    );
    for n in &names {
        let path = bin_dir.join(n);
        assert!(path.exists(), "lipsește programul {}", path.display());
        writeln!(
            s,
            "    ({n:?}, include_bytes!({:?})),",
            path.display().to_string()
        )
        .unwrap();
    }
    s.push_str("];\n");
    fs::write(out.join("user_programs.rs"), s).unwrap();
}

/// Generează cele 256 de stub-uri de întrerupere (assembly, sintaxă Intel) și
/// tabelul lor de adrese. Excepțiile cu cod de eroare pus de CPU nu mai împing
/// un 0; restul împing un 0 ca toate cadrele să aibă aceeași formă.
fn generate_isr_stubs() {
    const WITH_ERROR_CODE: [u32; 10] = [8, 10, 11, 12, 13, 14, 17, 21, 29, 30];
    let mut s = String::from(
        "// Generat de build.rs — nu editați.\n.section .text\n.balign 16\n.global isr_common\nisr_common:\n",
    );
    for r in [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13",
        "r14", "r15",
    ] {
        writeln!(s, "    push {r}").unwrap();
    }
    // `interrupt_dispatch` întoarce cadrul la care se revine: același sau al
    // altui task (comutare de context).
    s.push_str("    cld\n    mov rdi, rsp\n    call interrupt_dispatch\n    mov rsp, rax\n");
    for r in [
        "r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8", "rbp", "rdi", "rsi", "rdx", "rcx",
        "rbx", "rax",
    ] {
        writeln!(s, "    pop {r}").unwrap();
    }
    s.push_str("    add rsp, 16\n    iretq\n");
    for v in 0..256u32 {
        writeln!(s, ".balign 16\nisr_stub_{v}:").unwrap();
        if !WITH_ERROR_CODE.contains(&v) {
            s.push_str("    push 0\n");
        }
        writeln!(s, "    push {v}\n    jmp isr_common").unwrap();
    }
    s.push_str(".section .rodata\n.balign 8\n.global isr_table\nisr_table:\n");
    for v in 0..256u32 {
        writeln!(s, "    .quad isr_stub_{v}").unwrap();
    }
    s.push_str(".section .text\n");
    fs::write(PathBuf::from(env::var("OUT_DIR").unwrap()).join("isr.s"), s).unwrap();
}
