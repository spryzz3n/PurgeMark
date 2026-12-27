#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "pm/blockio.hpp"
#include "pm/crypto.hpp"

namespace pm {

// Which regions of the target get read back. Always includes the first and
// last sample (partition tables and backup GPT live there), plus `count`
// pseudo-random ones from `seed`, so a report can be reproduced.
struct SamplePlan {
    std::vector<std::uint64_t> offsets;  // sorted, unique, aligned
    std::uint32_t sample_bytes = 0;
    std::uint64_t seed = 0;
};

// Never plans more samples than there are sample-sized slots on the target: asking
// for at least that many reads every slot.
SamplePlan plan_samples(std::uint64_t target_size, std::uint32_t alignment, std::uint32_t sample_bytes,
                        std::uint32_t count, std::uint64_t seed);

// Upper limit for a requested sample count. At 64 KiB each that's 64 GB of reading;
// past that, a full read-back is the better tool.
inline constexpr std::uint32_t kMaxVerifySamples = 1'000'000;

struct VerifyReport {
    std::string mode;  // "pattern" or "changed"
    std::uint32_t samples = 0;
    std::uint64_t bytes_checked = 0;
    std::uint32_t mismatches = 0;
    std::optional<std::uint64_t> first_mismatch;
    std::uint32_t skipped = 0;  // "changed": samples that were uniform before the erase
    bool inconclusive = false;  // "changed": every sample was skipped
    std::string error;          // I/O failure during verification
    std::uint64_t seed = 0;
    std::uint32_t sample_bytes = 0;
    bool full = false;                  // every byte was read back, not a sample
    std::uint64_t target_bytes = 0;     // size of what was checked, for coverage

    bool passed() const { return error.empty() && mismatches == 0 && !inconclusive && samples > 0; }
};

// Produces the bytes the target should contain at an offset.
using ExpectedContent = std::function<void(std::uint64_t offset, std::span<std::uint8_t> out)>;

// After an overwrite: every sampled byte must equal the written pattern.
VerifyReport verify_pattern(const Target& target, const SamplePlan& plan, const ExpectedContent& expected);

// The same check over the whole target, read in large chunks. Takes as long
// as the overwrite did. Progress returning false stops it (recorded as an error).
using VerifyProgress = std::function<bool(std::uint64_t done, std::uint64_t total)>;
VerifyReport verify_pattern_full(const Target& target, const ExpectedContent& expected,
                                 const VerifyProgress& progress = {});

// Share of the target that was read back, as a percent string for the
// certificate ("100%", "0.0061%"). Rounds down, so a sample never shows as 100%.
std::string coverage_percent(std::uint64_t bytes_checked, std::uint64_t target_bytes);

// For firmware methods, whose post-erase content is vendor-defined (zeros, ones,
// or ciphertext under a discarded key). Before the erase, random canaries are
// written into every sample region; afterwards none of them may remain. Unlike
// comparing against prior content, this is conclusive even on a blank drive and
// catches firmware that reports success without erasing.
Result<ExpectedContent> plant_canaries(const Target& target, const SamplePlan& plan);
VerifyReport verify_canaries_gone(const Target& target, const SamplePlan& plan, const ExpectedContent& canary);

// Compares against content fingerprinted before the erase: each sample
// must differ from its pre-erase fingerprint. Samples that were uniform before
// (e.g. never-written zeros) prove nothing and are skipped.
struct Fingerprint {
    Sha256 digest{};
    bool uniform = false;
};
Result<std::vector<Fingerprint>> fingerprint(const Target& target, const SamplePlan& plan);
VerifyReport verify_changed(const Target& target, const SamplePlan& plan, const std::vector<Fingerprint>& before);

}  // namespace pm
