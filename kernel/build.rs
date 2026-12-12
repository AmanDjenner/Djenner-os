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
}
