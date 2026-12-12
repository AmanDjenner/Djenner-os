//! Alocator dinamic opțional. Un program care folosește `alloc` declară
//! `djenner_rt::global_heap!();` și apelează [`init`] la pornire.

use linked_list_allocator::LockedHeap;

/// Alocatorul (folosit de macro-ul [`crate::global_heap`]).
pub static HEAP: LockedHeap = LockedHeap::empty();

/// Alocă `bytes` de memorie de la kernel (în cota procesului) pentru heap.
pub fn init(bytes: u64) -> crate::SysResult<()> {
    let start = crate::memory_map(0, bytes, true)?;
    // SAFETY: regiunea tocmai a fost mapată, scriptibilă, doar pentru acest proces,
    // iar `init` se apelează o singură dată, înainte de prima alocare.
    unsafe { HEAP.lock().init(start as *mut u8, bytes as usize) };
    Ok(())
}

/// Declară heap-ul DJENNER drept alocatorul global al programului.
#[macro_export]
macro_rules! global_heap {
    () => {
        #[global_allocator]
        static GLOBAL: $crate::heap::Global = $crate::heap::Global;
    };
}

/// Alocatorul global: deleagă la [`HEAP`].
pub struct Global;

// SAFETY: deleagă integral la `LockedHeap`, care respectă contractul `GlobalAlloc`.
unsafe impl core::alloc::GlobalAlloc for Global {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        // SAFETY: același contract ca al apelantului.
        unsafe { core::alloc::GlobalAlloc::alloc(&HEAP, layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        // SAFETY: același contract ca al apelantului.
        unsafe { core::alloc::GlobalAlloc::dealloc(&HEAP, ptr, layout) }
    }
}
