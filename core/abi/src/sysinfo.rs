//! Statisticile de sistem întoarse de syscall-ul `SystemInfo`.

/// Instantaneu al stării sistemului.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SystemStats {
    /// Nanosecunde de la pornire.
    pub uptime_ns: u64,
    /// Tick-uri ale timerului de la pornire.
    pub timer_ticks: u64,
    /// Comutări de context de la pornire.
    pub context_switches: u64,
    /// Cadre fizice (4 KiB) libere.
    pub free_frames: u64,
    /// Cadre fizice gestionate.
    pub total_frames: u64,
    /// Octeți liberi în heap-ul kernelului.
    pub heap_free: u64,
    /// Mărimea heap-ului kernelului.
    pub heap_total: u64,
    /// Task-uri existente (fire ale kernelului și procese).
    pub tasks: u64,
    /// Procese din spațiul utilizator care rulează.
    pub processes: u64,
}

impl SystemStats {
    /// Mărimea formei binare.
    pub const SIZE: usize = 9 * 8;

    fn fields(&self) -> [u64; 9] {
        [
            self.uptime_ns,
            self.timer_ticks,
            self.context_switches,
            self.free_frames,
            self.total_frames,
            self.heap_free,
            self.heap_total,
            self.tasks,
            self.processes,
        ]
    }

    /// Forma binară little-endian.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        for (i, v) in self.fields().iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// Decodează forma binară; `None` dacă e prea scurtă.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let b = b.get(..Self::SIZE)?;
        let f = |i: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[i * 8..i * 8 + 8]);
            u64::from_le_bytes(x)
        };
        Some(SystemStats {
            uptime_ns: f(0),
            timer_ticks: f(1),
            context_switches: f(2),
            free_frames: f(3),
            total_frames: f(4),
            heap_free: f(5),
            heap_total: f(6),
            tasks: f(7),
            processes: f(8),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let s = SystemStats {
            uptime_ns: 1,
            timer_ticks: 2,
            context_switches: 3,
            free_frames: 4,
            total_frames: 5,
            heap_free: 6,
            heap_total: 7,
            tasks: 8,
            processes: u64::MAX,
        };
        assert_eq!(SystemStats::decode(&s.encode()), Some(s));
        assert_eq!(
            SystemStats::decode(&s.encode()[..SystemStats::SIZE - 1]),
            None
        );
    }
}
