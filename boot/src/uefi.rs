//! Legături minime către specificația UEFI 2.x: doar tabelele, protocoalele și
//! funcțiile folosite de bootloader. Ordinea câmpurilor urmează specificația;
//! câmpurile nefolosite sunt păstrate ca `usize`, ca să ocupe locul corect.

#![allow(dead_code)]

use core::ffi::c_void;
use core::fmt;

pub type Handle = *mut c_void;
pub type Status = usize;
pub const SUCCESS: Status = 0;

#[repr(C)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct SystemTable {
    pub hdr: TableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: Handle,
    pub con_in: *mut c_void,
    pub console_out_handle: Handle,
    pub con_out: *mut TextOutput,
    pub standard_error_handle: Handle,
    pub std_err: *mut TextOutput,
    pub runtime_services: *mut c_void,
    pub boot_services: *mut BootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *const ConfigurationTable,
}

#[repr(C)]
pub struct TextOutput {
    pub reset: unsafe extern "efiapi" fn(*mut TextOutput, bool) -> Status,
    pub output_string: unsafe extern "efiapi" fn(*mut TextOutput, *const u16) -> Status,
    test_string: usize,
    query_mode: usize,
    set_mode: usize,
    pub set_attribute: unsafe extern "efiapi" fn(*mut TextOutput, usize) -> Status,
    pub clear_screen: unsafe extern "efiapi" fn(*mut TextOutput) -> Status,
    set_cursor_position: usize,
    enable_cursor: usize,
    mode: *mut c_void,
}

/// Tipuri de memorie UEFI folosite de bootloader.
pub mod memtype {
    /// Date ale încărcătorului (BootInfo, tabele de pagini, stivă).
    pub const LOADER_DATA: u32 = 2;
    /// Tip definit de sistemul de operare (interval 0x8000_0000+): imaginea kernelului.
    pub const DJENNER_KERNEL: u32 = 0x8000_0000;
}

#[repr(C)]
pub struct BootServices {
    pub hdr: TableHeader,
    raise_tpl: usize,
    restore_tpl: usize,
    pub allocate_pages: unsafe extern "efiapi" fn(
        alloc_type: u32,
        memory_type: u32,
        pages: usize,
        memory: *mut u64,
    ) -> Status,
    free_pages: usize,
    pub get_memory_map: unsafe extern "efiapi" fn(
        map_size: *mut usize,
        map: *mut u8,
        map_key: *mut usize,
        descriptor_size: *mut usize,
        descriptor_version: *mut u32,
    ) -> Status,
    allocate_pool: usize,
    free_pool: usize,
    create_event: usize,
    set_timer: usize,
    wait_for_event: usize,
    signal_event: usize,
    close_event: usize,
    check_event: usize,
    install_protocol_interface: usize,
    reinstall_protocol_interface: usize,
    uninstall_protocol_interface: usize,
    pub handle_protocol: unsafe extern "efiapi" fn(
        handle: Handle,
        protocol: *const Guid,
        interface: *mut *mut c_void,
    ) -> Status,
    reserved: usize,
    register_protocol_notify: usize,
    locate_handle: usize,
    locate_device_path: usize,
    install_configuration_table: usize,
    load_image: usize,
    start_image: usize,
    exit: usize,
    unload_image: usize,
    pub exit_boot_services: unsafe extern "efiapi" fn(image: Handle, map_key: usize) -> Status,
    get_next_monotonic_count: usize,
    pub stall: unsafe extern "efiapi" fn(microseconds: usize) -> Status,
    pub set_watchdog_timer: unsafe extern "efiapi" fn(
        timeout: usize,
        code: u64,
        size: usize,
        data: *const u16,
    ) -> Status,
    connect_controller: usize,
    disconnect_controller: usize,
    open_protocol: usize,
    close_protocol: usize,
    open_protocol_information: usize,
    protocols_per_handle: usize,
    locate_handle_buffer: usize,
    pub locate_protocol: unsafe extern "efiapi" fn(
        protocol: *const Guid,
        registration: *mut c_void,
        interface: *mut *mut c_void,
    ) -> Status,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub d1: u32,
    pub d2: u16,
    pub d3: u16,
    pub d4: [u8; 8],
}

/// ACPI 2.0+ RSDP.
pub const ACPI_20_TABLE_GUID: Guid = Guid {
    d1: 0x8868_e871,
    d2: 0xe4f1,
    d3: 0x11d3,
    d4: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
};
pub const LOADED_IMAGE_GUID: Guid = Guid {
    d1: 0x5B1B_31A1,
    d2: 0x9562,
    d3: 0x11d2,
    d4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};
pub const SIMPLE_FILE_SYSTEM_GUID: Guid = Guid {
    d1: 0x964E_5B22,
    d2: 0x6459,
    d3: 0x11d2,
    d4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};
pub const GOP_GUID: Guid = Guid {
    d1: 0x9042_a9de,
    d2: 0x23dc,
    d3: 0x4a38,
    d4: [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
};

#[repr(C)]
pub struct ConfigurationTable {
    pub vendor_guid: Guid,
    pub vendor_table: *const c_void,
}

#[repr(C)]
pub struct MemoryDescriptor {
    pub ty: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

#[repr(C)]
pub struct LoadedImage {
    pub revision: u32,
    pub parent_handle: Handle,
    pub system_table: *mut SystemTable,
    pub device_handle: Handle,
}

#[repr(C)]
pub struct SimpleFileSystem {
    pub revision: u64,
    pub open_volume: unsafe extern "efiapi" fn(*mut SimpleFileSystem, *mut *mut File) -> Status,
}

pub const FILE_MODE_READ: u64 = 1;

#[repr(C)]
pub struct File {
    pub revision: u64,
    pub open: unsafe extern "efiapi" fn(*mut File, *mut *mut File, *const u16, u64, u64) -> Status,
    pub close: unsafe extern "efiapi" fn(*mut File) -> Status,
    delete: usize,
    pub read: unsafe extern "efiapi" fn(*mut File, *mut usize, *mut u8) -> Status,
    write: usize,
    pub get_position: unsafe extern "efiapi" fn(*mut File, *mut u64) -> Status,
    pub set_position: unsafe extern "efiapi" fn(*mut File, u64) -> Status,
    get_info: usize,
    set_info: usize,
    flush: usize,
}

#[repr(C)]
pub struct GraphicsOutput {
    query_mode: usize,
    set_mode: usize,
    blt: usize,
    pub mode: *const GraphicsMode,
}

#[repr(C)]
pub struct GraphicsMode {
    pub max_mode: u32,
    pub mode: u32,
    pub info: *const GraphicsModeInfo,
    pub size_of_info: usize,
    pub frame_buffer_base: u64,
    pub frame_buffer_size: usize,
}

#[repr(C)]
pub struct GraphicsModeInfo {
    pub version: u32,
    pub horizontal_resolution: u32,
    pub vertical_resolution: u32,
    /// 0 = RGB rezervat 8 biți, 1 = BGR rezervat 8 biți, 2 = mască, 3 = doar BLT.
    pub pixel_format: u32,
    pub pixel_information: [u32; 4],
    pub pixels_per_scan_line: u32,
}

/// Culori pentru `set_attribute` (fundal negru).
pub mod color {
    pub const LIGHT_GREEN: usize = 0x0A;
    pub const LIGHT_CYAN: usize = 0x0B;
    pub const LIGHT_RED: usize = 0x0C;
    pub const YELLOW: usize = 0x0E;
    pub const WHITE: usize = 0x0F;
    pub const LIGHT_GRAY: usize = 0x07;
}

/// Consola text UEFI, folosibilă cu `write!`.
pub struct Console {
    out: *mut TextOutput,
    buf: [u16; 128],
    len: usize,
}

impl Console {
    /// # Safety
    /// `out` trebuie să fie protocolul ConOut valid al firmware-ului.
    pub unsafe fn new(out: *mut TextOutput) -> Self {
        Console {
            out,
            buf: [0; 128],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        // SAFETY: `out` este valid conform contractului lui `new`.
        unsafe { ((*self.out).clear_screen)(self.out) };
    }

    pub fn color(&mut self, attr: usize) {
        self.flush();
        // SAFETY: ca mai sus.
        unsafe { ((*self.out).set_attribute)(self.out, attr) };
    }

    /// Scrie un șir UTF-16 terminat cu 0, primit de la firmware.
    ///
    /// # Safety
    /// `s` trebuie să fie nul sau un șir UTF-16 valid, terminat cu 0.
    pub unsafe fn write_ucs2(&mut self, s: *const u16) {
        if s.is_null() {
            return;
        }
        self.flush();
        // SAFETY: garantat de apelant.
        unsafe { ((*self.out).output_string)(self.out, s) };
    }

    fn push(&mut self, c: u16) {
        if self.len >= self.buf.len() - 1 {
            self.flush();
        }
        self.buf[self.len] = c;
        self.len += 1;
    }

    fn flush(&mut self) {
        if self.len == 0 {
            return;
        }
        self.buf[self.len] = 0;
        // SAFETY: bufferul e terminat cu 0, iar `out` este valid.
        unsafe { ((*self.out).output_string)(self.out, self.buf.as_ptr()) };
        self.len = 0;
    }
}

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            if ch == '\n' {
                self.push(u16::from(b'\r'));
            }
            let mut units = [0u16; 2];
            let encoded = ch.encode_utf16(&mut units);
            // Consola UEFI acceptă doar UCS-2: caracterele din afara BMP devin '?'.
            if encoded.len() == 1 {
                self.push(encoded[0]);
            } else {
                self.push(u16::from(b'?'));
            }
        }
        self.flush();
        Ok(())
    }
}
