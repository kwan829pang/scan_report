//! OS-specific host inspection helpers.

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
compile_error!("security_tool supports Windows and Linux only");

/// Process memory usage summary (metadata only; no content).
#[derive(Debug, Clone)]
pub struct ProcessMemorySummary {
    pub pid: u32,
    pub name: String,
    pub working_set_bytes: u64,
    pub virtual_bytes: u64,
}

/// Virtual memory region metadata (addresses/size/protect/state only).
#[derive(Debug, Clone)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub protect: String,
    pub state: String,
}

impl std::fmt::Display for MemoryRegion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:<36} {:>10} {:<8} {}",
            format!("0x{:x}-0x{:x}", self.start, self.end),
            crate::model::format_bytes(self.size_bytes()),
            self.protect,
            self.state
        )
    }
}

impl MemoryRegion {
    pub fn size_bytes(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn overlap_bytes(&self, start: u64, end: u64) -> u64 {
        let lo = self.start.max(start);
        let hi = self.end.min(end);
        hi.saturating_sub(lo)
    }
}
