// IDENTIFY data, sense data and log pages come from the drive, or from whatever
// sits between it and us (a USB bridge, a faulty controller).
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include "pm/ata.hpp"
#include "pm/nvme.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> in(data, size);

    std::array<std::uint8_t, 512> ata{};
    std::copy_n(data, std::min(size, ata.size()), ata.begin());
    (void)pm::parse_ata_identify(ata);
    (void)pm::parse_dco_identify(ata);
    (void)pm::parse_ata_sense(in);

    std::array<std::uint8_t, 4096> page{};
    std::copy_n(data, std::min(size, page.size()), page.begin());
    (void)pm::parse_nvme_identify_ctrl(page);
    (void)pm::parse_nvme_identify_ns(page, 1);
    (void)pm::count_active_namespaces(page);
    (void)pm::parse_nvme_sanitize_log(in);
    return 0;
}
