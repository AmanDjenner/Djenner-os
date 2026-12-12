//! GDT și TSS: segmentele de cod/date ale kernelului și ale utilizatorului
//! (pentru v0.2) și stivele IST pe care rulează excepțiile grave.

use crate::sync::BootCell;
use core::arch::asm;
use core::mem::size_of;

pub const KERNEL_CODE: u16 = 0x08;
pub const KERNEL_DATA: u16 = 0x10;
const TSS_SELECTOR: u16 = 0x28;

/// Indicii IST (1-based, cum îi așteaptă IDT-ul).
pub const IST_DOUBLE_FAULT: u8 = 1;
pub const IST_NMI: u8 = 2;
pub const IST_MACHINE_CHECK: u8 = 3;

const IST_STACK_SIZE: usize = 16 * 1024;

#[repr(C, packed)]
struct Tss {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap_base: u16,
}

const _: () = assert!(size_of::<Tss>() == 104);

#[repr(C, align(16))]
struct Stack([u8; IST_STACK_SIZE]);

static DF_STACK: BootCell<Stack> = BootCell::new(Stack([0; IST_STACK_SIZE]));
static NMI_STACK: BootCell<Stack> = BootCell::new(Stack([0; IST_STACK_SIZE]));
static MC_STACK: BootCell<Stack> = BootCell::new(Stack([0; IST_STACK_SIZE]));
static TSS: BootCell<Tss> = BootCell::new(Tss {
    reserved0: 0,
    rsp: [0; 3],
    reserved1: 0,
    ist: [0; 7],
    reserved2: 0,
    reserved3: 0,
    iomap_base: 0,
});
static GDT: BootCell<[u64; 7]> = BootCell::new([0; 7]);

fn stack_top(s: &BootCell<Stack>) -> u64 {
    s.get() as u64 + IST_STACK_SIZE as u64
}

/// Intervalul `[jos, sus)` al stivei IST pentru #DF (folosit de teste).
pub fn double_fault_stack() -> (u64, u64) {
    let top = stack_top(&DF_STACK);
    (top - IST_STACK_SIZE as u64, top)
}

/// Valoarea IST1 din TSS-ul încărcat.
pub fn tss_ist(index: u8) -> u64 {
    // SAFETY: citire din TSS-ul static; câmp nealiniat citit prin `read_unaligned`.
    unsafe {
        let ist = core::ptr::addr_of!((*TSS.get()).ist).read_unaligned();
        ist[usize::from(index - 1)]
    }
}

/// Selectorii segmentelor utilizator (cu RPL 3).
pub const USER_CODE: u16 = 0x20 | 3;
pub const USER_DATA: u16 = 0x18 | 3;

/// Stiva kernelului pe care CPU o încarcă la o întrerupere venită din inelul 3.
pub fn set_rsp0(top: u64) {
    // SAFETY: scriere în TSS-ul static; câmp nealiniat scris prin `write_unaligned`.
    unsafe {
        let rsp = core::ptr::addr_of_mut!((*TSS.get()).rsp);
        let mut v = rsp.read_unaligned();
        v[0] = top;
        rsp.write_unaligned(v);
    }
}

/// Încarcă GDT-ul, reîncarcă registrele de segment și TSS-ul.
pub fn init() {
    let mut ist = [0u64; 7];
    ist[usize::from(IST_DOUBLE_FAULT - 1)] = stack_top(&DF_STACK);
    ist[usize::from(IST_NMI - 1)] = stack_top(&NMI_STACK);
    ist[usize::from(IST_MACHINE_CHECK - 1)] = stack_top(&MC_STACK);
    // SAFETY: inițializare unică la pornire, înainte de activarea întreruperilor.
    unsafe {
        TSS.get().write(Tss {
            reserved0: 0,
            rsp: [0; 3],
            reserved1: 0,
            ist,
            reserved2: 0,
            reserved3: 0,
            iomap_base: size_of::<Tss>() as u16, // fără bitmap I/O
        });
    }

    let base = TSS.get() as u64;
    let limit = size_of::<Tss>() as u64 - 1;
    let tss_low = (limit & 0xFFFF)
        | ((base & 0xFF_FFFF) << 16)
        | (0x89 << 40) // prezent, TSS 64 biți disponibil
        | (((limit >> 16) & 0xF) << 48)
        | (((base >> 24) & 0xFF) << 56);
    let tss_high = base >> 32;

    // SAFETY: ca mai sus; descriptorii sunt cei standard pentru long mode.
    unsafe {
        GDT.get().write([
            0,
            0x00AF_9A00_0000_FFFF, // 0x08 cod kernel (L=1)
            0x00CF_9200_0000_FFFF, // 0x10 date kernel
            0x00CF_F200_0000_FFFF, // 0x18 date utilizator (DPL 3)
            0x00AF_FA00_0000_FFFF, // 0x20 cod utilizator (DPL 3)
            tss_low,               // 0x28 TSS
            tss_high,
        ]);

        #[repr(C, packed)]
        struct Pointer {
            limit: u16,
            base: u64,
        }
        let ptr = Pointer {
            limit: (7 * 8 - 1) as u16,
            base: GDT.get() as u64,
        };
        asm!("lgdt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
        asm!(
            "push {code}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {data:x}",
            "mov es, {data:x}",
            "mov ss, {data:x}",
            "mov fs, {zero:x}",
            "mov gs, {zero:x}",
            code = in(reg) u64::from(KERNEL_CODE),
            data = in(reg) u64::from(KERNEL_DATA),
            zero = in(reg) 0u64,
            tmp = out(reg) _,
        );
        asm!("ltr {0:x}", in(reg) TSS_SELECTOR, options(nostack, preserves_flags));
    }
}
