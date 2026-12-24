#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace pm {

enum class Bus { Nvme, Sata, Usb, Scsi, Virtio, Mmc, Unknown };

std::string to_string(Bus bus);

struct Device {
    std::string name;  // kernel name, e.g. "nvme0n1", "sda"
    std::string path;  // "/dev/<name>"
    std::string model;
    std::string serial;    // empty when sysfs doesn't expose it (SATA: comes from IDENTIFY later)
    std::string firmware;
    Bus bus = Bus::Unknown;
    std::uint64_t size_bytes = 0;
    std::uint64_t diskseq = 0;  // new for every disk the kernel attaches; 0 if not exposed (before Linux 5.15)
    bool rotational = false;               // from sysfs; probe() clears it if the drive says it's an SSD
    bool removable = false;
    bool read_only = false;
    bool hidden_area_unchecked = false;    // set by probe(): an HPA or DCO is possible and couldn't be ruled out
    std::vector<std::string> partitions;   // e.g. {"sda1", "sda2"}
    std::vector<std::string> mountpoints;  // of the disk or any of its partitions
    std::vector<std::string> holders;      // dm/md/LVM devices stacked on top
    std::vector<std::string> swaps;        // active swap areas on the disk or its partitions
    bool held_exclusively = false;         // none of the above, yet the kernel says it's taken (ZFS, btrfs)

    bool in_use() const { return !mountpoints.empty() || !holders.empty() || !swaps.empty() || held_exclusively; }
};

// True if something in the kernel or another process holds the disk or one of its
// partitions. Opens it read-only with O_EXCL for a moment. False if it can't be
// opened for another reason, e.g. without root.
bool is_held_exclusively(const std::string& dev_path);

// Roots are injectable so tests can point at a fake sysfs/procfs tree.
struct SystemRoots {
    std::filesystem::path sys = "/sys";
    std::filesystem::path mounts = "/proc/self/mounts";
    std::filesystem::path swaps = "/proc/swaps";
    std::function<bool(const std::string& dev_path)> is_held = is_held_exclusively;
};

// Enumerates whole-disk block devices. Never writes, but opens
// disks that look free for a moment to ask the kernel if they really are.
// Hides virtual devices (loop, dm, md, zram...) that are never erase targets.
std::vector<Device> list_devices(const SystemRoots& roots = {});

// Describes one disk by name or /dev path, including virtual ones that
// list_devices() hides (loop devices are used as test targets).
std::optional<Device> find_device(const std::string& name_or_path, const SystemRoots& roots = {});

}  // namespace pm
