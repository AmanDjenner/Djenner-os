//! IDT, cele 32 de excepții x86 și dispecerul întreruperilor hardware.
//!
//! Toate cele 256 de vectoare au un stub în assembly (generat de build.rs) care
//! salvează registrele într-un [`InterruptFrame`] și apelează `interrupt_dispatch`.

use crate::gdt;
use crate::klog;
use crate::sync::BootCell;
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use djenner_abi::error::ErrorCode;

global_asm!(include_str!(concat!(env!("OUT_DIR"), "/isr.s")));

unsafe extern "C" {
    static isr_table: [u64; 256];
}

/// Starea procesorului la intrarea în întrerupere (ordinea din stub-ul asm).
#[repr(C)]
#[derive(Debug)]
pub struct InterruptFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

const EMPTY: IdtEntry = IdtEntry {
    offset_low: 0,
    selector: 0,
    ist: 0,
    attributes: 0,
    offset_mid: 0,
    offset_high: 0,
    reserved: 0,
};

static IDT: BootCell<[IdtEntry; 256]> = BootCell::new([EMPTY; 256]);

/// Handler pentru un vector ≥ 32.
pub type Handler = fn(&mut InterruptFrame);
static HANDLERS: [AtomicUsize; 256] = [const { AtomicUsize::new(0) }; 256];

static BREAKPOINTS: AtomicU64 = AtomicU64::new(0);
/// Adresa la care se reia execuția după un #PF așteptat (teste); 0 = niciuna.
static PF_RESUME: AtomicU64 = AtomicU64::new(0);
static LAST_PF_ADDRESS: AtomicU64 = AtomicU64::new(0);
/// Valoarea RSP observată în handlerul de #DF (pentru testul IST).
static DF_RSP: AtomicU64 = AtomicU64::new(0);

const EXCEPTIONS: [&str; 32] = [
    "împărțire la zero",
    "depanare",
    "NMI",
    "breakpoint",
    "depășire",
    "în afara limitelor",
    "instrucțiune invalidă",
    "dispozitiv indisponibil",
    "double fault",
    "rezervat",
    "TSS invalid",
    "segment absent",
    "eroare de stivă",
    "protecție generală",
    "eroare de pagină",
    "rezervat",
    "eroare x87",
    "aliniere",
    "machine check",
    "eroare SIMD",
    "virtualizare",
    "protecție control-flow",
    "rezervat",
    "rezervat",
    "rezervat",
    "rezervat",
    "rezervat",
    "rezervat",
    "injecție hypervisor",
    "VMM",
    "securitate",
    "rezervat",
];

/// Construiește și încarcă IDT-ul.
pub fn init() {
    // SAFETY: tabelul de stub-uri este definit în isr.s; IDT-ul se scrie o
    // singură dată, la pornire, cu întreruperile dezactivate.
    unsafe {
        let idt = &mut *IDT.get();
        for (v, entry) in idt.iter_mut().enumerate() {
            let addr = isr_table[v];
            let ist = match v {
                8 => gdt::IST_DOUBLE_FAULT,
                2 => gdt::IST_NMI,
                18 => gdt::IST_MACHINE_CHECK,
                _ => 0,
            };
            *entry = IdtEntry {
                offset_low: addr as u16,
                selector: gdt::KERNEL_CODE,
                ist,
                attributes: 0x8E, // prezent, DPL 0, interrupt gate
                offset_mid: (addr >> 16) as u16,
                offset_high: (addr >> 32) as u32,
                reserved: 0,
            };
        }
        #[repr(C, packed)]
        struct Pointer {
            limit: u16,
            base: u64,
        }
        let ptr = Pointer {
            limit: (256 * 16 - 1) as u16,
            base: IDT.get() as u64,
        };
        asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
    }
}

/// Înregistrează un handler pentru un vector de întrerupere hardware (≥ 32).
#[allow(dead_code)] // primul utilizator: timerul APIC (M5)
pub fn register(vector: u8, handler: Handler) -> Result<(), ErrorCode> {
    if vector < 32 {
        return Err(ErrorCode::InvalidArgument);
    }
    HANDLERS[usize::from(vector)]
        .compare_exchange(0, handler as usize, Ordering::AcqRel, Ordering::Acquire)
        .map(|_| ())
        .map_err(|_| ErrorCode::InvalidArgument)
}

fn read_cr2() -> u64 {
    let v: u64;
    // SAFETY: citirea CR2 nu are efecte secundare.
    unsafe { asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[unsafe(no_mangle)]
extern "sysv64" fn interrupt_dispatch(frame: &mut InterruptFrame) {
    match frame.vector {
        3 => {
            BREAKPOINTS.fetch_add(1, Ordering::Relaxed);
        }
        8 => {
            let rsp: u64;
            // SAFETY: citirea RSP.
            unsafe { asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags)) };
            DF_RSP.store(rsp, Ordering::Relaxed);
            panic!(
                "double fault la rip=0x{:x} (rulez pe stiva IST, rsp=0x{rsp:x})",
                frame.rip
            );
        }
        14 => {
            let addr = read_cr2();
            let resume = PF_RESUME.swap(0, Ordering::AcqRel);
            if resume != 0 {
                LAST_PF_ADDRESS.store(addr, Ordering::Relaxed);
                frame.rip = resume;
                return;
            }
            panic!(
                "eroare de pagină la adresa 0x{addr:x} (cod 0x{:x}), rip=0x{:x}",
                frame.error_code, frame.rip
            );
        }
        v @ 0..=31 => panic!(
            "excepția {v} ({}) la rip=0x{:x}, cod de eroare 0x{:x}",
            EXCEPTIONS[v as usize], frame.rip, frame.error_code
        ),
        v => {
            let h = HANDLERS[v as usize].load(Ordering::Acquire);
            if h == 0 {
                klog!(Warn, Interrupts, "întrerupere neașteptată pe vectorul {v}");
            } else {
                // SAFETY: valoarea a fost scrisă doar de `register`, dintr-un `Handler`.
                let h: Handler = unsafe { core::mem::transmute::<usize, Handler>(h) };
                h(frame);
            }
        }
    }
}

/// Numărul de breakpoint-uri (`int3`) tratate.
pub fn breakpoints() -> u64 {
    BREAKPOINTS.load(Ordering::Relaxed)
}

/// Citește 8 octeți de la `addr`. Dacă accesul produce #PF, întoarce
/// `Err(adresa raportată în CR2)` în loc să oprească sistemul.
pub fn probe_read(addr: u64) -> Result<u64, u64> {
    let value: u64;
    let faulted: u64;
    // SAFETY: dacă citirea produce #PF, handlerul reia execuția la eticheta 2
    // (adresa este publicată în PF_RESUME înainte de acces).
    unsafe {
        asm!(
            "lea {tmp}, [rip + 2f]",
            "mov [{resume}], {tmp}",
            "xor {faulted:e}, {faulted:e}",
            "mov {value}, [{addr}]",
            "jmp 3f",
            "2:",
            "mov {faulted:e}, 1",
            "3:",
            resume = in(reg) PF_RESUME.as_ptr(),
            addr = in(reg) addr,
            tmp = out(reg) _,
            value = out(reg) value,
            faulted = out(reg) faulted,
            options(nostack),
        );
    }
    PF_RESUME.store(0, Ordering::Release);
    if faulted == 0 {
        Ok(value)
    } else {
        Err(LAST_PF_ADDRESS.load(Ordering::Relaxed))
    }
}

/// IST-ul configurat pentru vectorul dat în IDT.
pub fn idt_ist(vector: u8) -> u8 {
    // SAFETY: citire din IDT-ul static.
    unsafe { (*IDT.get())[usize::from(vector)].ist }
}
