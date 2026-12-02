use sysinfo::{Disks, System};

use crate::model::{DiskVolumeInfo, MemoryInfo};

pub fn collect() -> (Option<MemoryInfo>, Vec<DiskVolumeInfo>) {
    let mut sys = System::new();
    sys.refresh_memory();

    let memory = Some(MemoryInfo {
        total_bytes: sys.total_memory(),
        used_bytes: sys.used_memory(),
        available_bytes: sys.available_memory(),
    });

    let disks = Disks::new_with_refreshed_list()
        .list()
        .iter()
        .filter(|d| d.total_space() > 0)
        .map(|d| DiskVolumeInfo {
            name: d.name().to_string_lossy().into_owned(),
            mount_point: d.mount_point().to_string_lossy().into_owned(),
            file_system: d.file_system().to_string_lossy().into_owned(),
            kind: format!("{:?}", d.kind()),
            total_bytes: d.total_space(),
            available_bytes: d.available_space(),
        })
        .collect();

    (memory, disks)
}
