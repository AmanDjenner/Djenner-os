//! Heap first-fit cu listă de blocuri libere, sortată după adresă.
//!
//! Toate mărimile și adresele sunt multipli de [`Heap::UNIT`] (16 octeți), deci
//! resturile rezultate la împărțirea unui bloc sunt fie 0, fie suficient de mari
//! pentru a ține un nod — nu se pierde niciun octet, iar la eliberare blocurile
//! vecine se lipesc la loc.

use core::alloc::Layout;
use core::mem::size_of;
use core::ptr::{self, null_mut};

#[repr(C)]
struct Node {
    size: usize,
    next: *mut Node,
}

/// Alocator heap peste o regiune de memorie furnizată de apelant.
pub struct Heap {
    head: *mut Node,
    free: usize,
    size: usize,
}

// SAFETY: heap-ul este folosit doar prin lacătul alocatorului global.
unsafe impl Send for Heap {}

const fn align_up(x: usize, a: usize) -> usize {
    (x + a - 1) & !(a - 1)
}

impl Heap {
    /// Granularitatea alocărilor.
    pub const UNIT: usize = 16;

    /// Heap gol (fără memorie).
    pub const fn empty() -> Self {
        Heap {
            head: null_mut(),
            free: 0,
            size: 0,
        }
    }

    /// Adaugă regiunea `[start, start + size)`.
    ///
    /// # Safety
    /// Regiunea trebuie să fie memorie validă, scriptibilă, nefolosită de
    /// altcineva, pe toată durata de viață a heap-ului.
    pub unsafe fn init(&mut self, start: usize, size: usize) {
        let s = align_up(start, Self::UNIT);
        let end = (start + size) & !(Self::UNIT - 1);
        if end <= s {
            return;
        }
        // SAFETY: garantat de apelant.
        unsafe { self.insert(s, end - s) };
        self.size += end - s;
    }

    /// Octeți liberi.
    pub fn free_bytes(&self) -> usize {
        self.free
    }

    /// Mărimea totală gestionată.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Numărul de blocuri libere (1 = complet nefragmentat).
    pub fn free_blocks(&self) -> usize {
        let mut n = 0;
        let mut cur = self.head;
        while !cur.is_null() {
            n += 1;
            // SAFETY: nodurile din listă sunt valide.
            cur = unsafe { (*cur).next };
        }
        n
    }

    fn block_size(layout: &Layout) -> usize {
        align_up(layout.size().max(size_of::<Node>()), Self::UNIT)
    }

    /// Alocă un bloc; întoarce null dacă nu există spațiu.
    pub fn alloc(&mut self, layout: Layout) -> *mut u8 {
        let size = Self::block_size(&layout);
        let align = layout.align().max(Self::UNIT);
        let mut prev: *mut *mut Node = &mut self.head;
        // SAFETY: parcurgem lista de noduri valide; scrierile rămân în interiorul
        // blocului liber ales.
        unsafe {
            while !(*prev).is_null() {
                let cur = *prev;
                let start = cur as usize;
                let end = start + (*cur).size;
                let alloc_start = align_up(start, align);
                let alloc_end = alloc_start + size;
                if alloc_end <= end {
                    let next = (*cur).next;
                    let front = alloc_start - start;
                    let back = end - alloc_end;
                    let mut link = next;
                    if back > 0 {
                        let b = alloc_end as *mut Node;
                        b.write(Node {
                            size: back,
                            next: link,
                        });
                        link = b;
                    }
                    if front > 0 {
                        let f = start as *mut Node;
                        f.write(Node {
                            size: front,
                            next: link,
                        });
                        link = f;
                    }
                    *prev = link;
                    self.free -= size;
                    return alloc_start as *mut u8;
                }
                prev = &mut (*cur).next;
            }
        }
        null_mut()
    }

    /// Eliberează un bloc alocat anterior cu același `layout`.
    ///
    /// # Safety
    /// `ptr` trebuie să provină din `alloc` cu același `layout` și să nu fi fost eliberat.
    pub unsafe fn dealloc(&mut self, ptr: *mut u8, layout: Layout) {
        let size = Self::block_size(&layout);
        // SAFETY: garantat de apelant.
        unsafe { self.insert(ptr as usize, size) };
    }

    /// Inserează un bloc liber în ordinea adreselor și îl lipește de vecini.
    unsafe fn insert(&mut self, addr: usize, size: usize) {
        // SAFETY: blocul [addr, addr+size) este liber și aliniat la UNIT.
        unsafe {
            let mut prev: *mut Node = null_mut();
            let mut cur = self.head;
            while !cur.is_null() && (cur as usize) < addr {
                prev = cur;
                cur = (*cur).next;
            }
            let node = addr as *mut Node;
            node.write(Node { size, next: cur });
            if prev.is_null() {
                self.head = node;
            } else {
                (*prev).next = node;
            }
            self.free += size;
            // Lipire cu următorul.
            if !cur.is_null() && addr + size == cur as usize {
                (*node).size += (*cur).size;
                (*node).next = (*cur).next;
            }
            // Lipire cu precedentul.
            if !prev.is_null() && prev as usize + (*prev).size == addr {
                (*prev).size += (*node).size;
                (*prev).next = (*node).next;
                ptr::write_bytes(node, 0, 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    struct Arena {
        mem: Vec<u8>,
        heap: Heap,
    }

    fn arena(size: usize) -> Arena {
        let mut mem = std::vec![0u8; size + 64];
        let mut heap = Heap::empty();
        // SAFETY: bufferul trăiește cât arena; nu e folosit altfel.
        unsafe { heap.init(mem.as_mut_ptr() as usize + 3, size) };
        Arena { mem, heap }
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn alocari_aliniate_si_disjuncte() {
        let mut a = arena(64 * 1024);
        let mut blocks = Vec::new();
        for (i, &(sz, al)) in [(1, 1), (24, 8), (100, 64), (4096, 4096), (7, 2), (300, 32)]
            .iter()
            .enumerate()
        {
            let p = a.heap.alloc(layout(sz, al));
            assert!(!p.is_null(), "alocarea {i} a eșuat");
            assert_eq!(p as usize % al.max(16), 0);
            blocks.push((p as usize, Heap::block_size(&layout(sz, al))));
        }
        blocks.sort();
        for w in blocks.windows(2) {
            assert!(w[0].0 + w[0].1 <= w[1].0, "blocuri suprapuse");
        }
        let lo = a.mem.as_ptr() as usize;
        assert!(
            blocks
                .iter()
                .all(|&(p, s)| p >= lo && p + s <= lo + a.mem.len())
        );
    }

    #[test]
    fn eliberarea_reface_un_singur_bloc() {
        let mut a = arena(32 * 1024);
        let total = a.heap.free_bytes();
        let mut ptrs = Vec::new();
        for i in 0..100 {
            let l = layout(8 + (i * 37) % 200, 1 << (i % 7));
            ptrs.push((a.heap.alloc(l), l));
        }
        // Eliberare în ordine amestecată.
        let mut order: Vec<usize> = (0..ptrs.len()).collect();
        order.sort_by_key(|&i| (i * 7919) % 101);
        for i in order {
            let (p, l) = ptrs[i];
            assert!(!p.is_null());
            unsafe { a.heap.dealloc(p, l) };
        }
        assert_eq!(a.heap.free_bytes(), total);
        assert_eq!(
            a.heap.free_blocks(),
            1,
            "fragmentare rămasă după eliberarea totală"
        );
    }

    #[test]
    fn epuizare_si_recuperare() {
        let mut a = arena(4096);
        let l = layout(512, 16);
        let mut v = Vec::new();
        loop {
            let p = a.heap.alloc(l);
            if p.is_null() {
                break;
            }
            v.push(p);
        }
        assert!(v.len() >= 7);
        assert!(a.heap.alloc(l).is_null());
        let p = v.pop().unwrap();
        unsafe { a.heap.dealloc(p, l) };
        assert!(!a.heap.alloc(l).is_null());
    }

    #[test]
    fn model_aleator_impotriva_unei_referinte() {
        // Generator determinist (LCG) ca testul să fie reproductibil.
        let mut seed = 0x1234_5678u64;
        let mut rnd = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        let mut a = arena(256 * 1024);
        let total = a.heap.free_bytes();
        let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
        for step in 0..20_000 {
            if live.is_empty() || rnd() % 3 != 0 {
                let l = layout(1 + rnd() % 2048, 1 << (rnd() % 8));
                let p = a.heap.alloc(l);
                if !p.is_null() {
                    let tag = (step % 251) as u8;
                    unsafe { core::ptr::write_bytes(p, tag, l.size()) };
                    live.push((p, l, tag));
                }
            } else {
                let i = rnd() % live.len();
                let (p, l, tag) = live.swap_remove(i);
                // Conținutul nu a fost suprascris de alte alocări.
                let s = unsafe { core::slice::from_raw_parts(p, l.size()) };
                assert!(s.iter().all(|&b| b == tag), "date corupte la pasul {step}");
                unsafe { a.heap.dealloc(p, l) };
            }
        }
        for (p, l, _) in live {
            unsafe { a.heap.dealloc(p, l) };
        }
        assert_eq!(a.heap.free_bytes(), total);
        assert_eq!(a.heap.free_blocks(), 1);
    }
}
