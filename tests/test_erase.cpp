// Overwrite, verification, and the full erase-to-certificate path on image files.

#include <sys/resource.h>

#include <algorithm>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "check.hpp"
#include "pm/blockio.hpp"
#include "pm/certificate.hpp"
#include "pm/erase.hpp"
#include "pm/overwrite.hpp"
#include "pm/verify.hpp"

namespace fs = std::filesystem;

// An image whose size is a multiple of 512 but not of 4096 or the 8 MiB chunk,
// so the tail paths get exercised.
constexpr std::uint64_t kImageSize = (8u << 20) + 3 * 512;

static fs::path make_image(const fs::path& dir, const std::string& name) {
    const fs::path p = dir / name;
    std::ofstream out(p, std::ios::binary);
    const std::string secret = "TOP SECRET payroll 2025 ";
    for (std::uint64_t i = 0; i < kImageSize; ++i) out.put(secret[i % secret.size()]);
    return p;
}

static std::shared_ptr<pm::Target> open_target(const fs::path& p, pm::Target::Mode m) {
    auto t = pm::Target::open(p.string(), m);
    CHECK(static_cast<bool>(t));
    return t ? t.value() : nullptr;
}

static void test_sample_plan() {
    const auto plan = pm::plan_samples(kImageSize, 512, 64 << 10, 200, 42);
    CHECK(plan.sample_bytes == (64u << 10));
    CHECK(plan.offsets.front() == 0);
    CHECK(plan.offsets.back() + plan.sample_bytes <= kImageSize);
    CHECK(plan.offsets.back() + plan.sample_bytes > kImageSize - 512);  // reaches the tail
    CHECK(std::is_sorted(plan.offsets.begin(), plan.offsets.end()));
    CHECK(std::all_of(plan.offsets.begin(), plan.offsets.end(), [](std::uint64_t o) { return o % 512 == 0; }));
    // Apart from the end-anchored last sample, samples never overlap.
    for (std::size_t i = 1; i + 1 < plan.offsets.size(); ++i) {
        CHECK(plan.offsets[i] - plan.offsets[i - 1] >= plan.sample_bytes);
    }
    CHECK(pm::plan_samples(kImageSize, 512, 64 << 10, 200, 42).offsets == plan.offsets);  // reproducible

    const auto tiny = pm::plan_samples(1024, 512, 64 << 10, 10, 1);
    CHECK(tiny.sample_bytes == 1024 && tiny.offsets.size() == 1);
    CHECK(pm::plan_samples(100, 512, 4096, 10, 1).offsets.empty());

    // Asking for more samples than fit reads every slot once, without planning the rest.
    const auto all = pm::plan_samples(1 << 20, 512, 64 << 10, 4'000'000'000u, 5);
    CHECK(all.offsets.size() == 16);
    for (std::size_t i = 0; i < all.offsets.size(); ++i) CHECK(all.offsets[i] == i * (64u << 10));
    CHECK(pm::plan_samples(1 << 20, 512, 64 << 10, 16, 5).offsets.size() == 16);
}

static void test_coverage_text() {
    CHECK(pm::coverage_percent(0, 0) == "0%");
    CHECK(pm::coverage_percent(10, 10) == "100%");
    CHECK(pm::coverage_percent(1, 2) == "50%");
    CHECK(pm::coverage_percent(999'999, 1'000'000) == "99.9999%");      // never rounds up to 100%
    CHECK(pm::coverage_percent(64ull << 20, 1'000'204'886'016ull) == "0.0067%");  // 64 MiB read back on 1 TB
    CHECK(pm::coverage_percent(1, 1ull << 40) == "<0.0001%");
    CHECK(pm::coverage_percent(15ull << 40, 30ull << 40) == "50%");        // large enough to need scaling
    CHECK(pm::coverage_percent((30ull << 40) - 1, 30ull << 40) == "99.9999%");
}

static void test_overwrite_and_verify(const fs::path& dir) {
    for (const auto pattern : {pm::Pattern::Random, pm::Pattern::Zero}) {
        const auto img = make_image(dir, "ow.img");
        auto t = open_target(img, pm::Target::Mode::Write);
        if (!t) return;
        const auto plan = pm::plan_samples(t->size(), 512, 64 << 10, 100, 7);
        const auto before = pm::fingerprint(*t, plan);
        CHECK(before && std::none_of(before->begin(), before->end(), [](const auto& f) { return f.uniform; }));

        pm::OverwriteOptions opts;
        opts.pattern = pattern;
        std::uint64_t last = 0;
        opts.progress = [&](std::uint64_t done, std::uint64_t) {
            CHECK(done > last);
            last = done;
            return true;
        };
        const auto ow = pm::overwrite(*t, opts);
        CHECK(ow && ow->bytes_written == kImageSize && last == kImageSize);
        if (!ow) return;

        const auto vp = pm::verify_pattern(*t, plan, ow->expected);
        CHECK(vp.passed() && vp.samples == plan.offsets.size() && vp.mismatches == 0);

        const auto vc = pm::verify_changed(*t, plan, before.value());
        CHECK(vc.passed() && vc.skipped == 0);

        std::uint64_t progress_seen = 0;
        const auto vf = pm::verify_pattern_full(*t, ow->expected, [&](std::uint64_t done, std::uint64_t) {
            progress_seen = done;
            return true;
        });
        CHECK(vf.passed() && vf.full && vf.bytes_checked == kImageSize && progress_seen == kImageSize);
        CHECK(pm::coverage_percent(vf.bytes_checked, vf.target_bytes) == "100%");
        CHECK(pm::coverage_percent(vp.bytes_checked, vp.target_bytes) != "100%");

        // Old data left where no sample looks: only the full read-back finds it.
        std::uint64_t hidden = 0;
        while (std::find(plan.offsets.begin(), plan.offsets.end(), hidden) != plan.offsets.end()) hidden += plan.sample_bytes;
        CHECK(hidden + plan.sample_bytes < plan.offsets.back());
        const std::vector<std::uint8_t> leftover(512, 'L');
        CHECK(static_cast<bool>(t->write_at(hidden + 1024, leftover)));
        CHECK(pm::verify_pattern(*t, plan, ow->expected).passed());
        const auto missed = pm::verify_pattern_full(*t, ow->expected);
        CHECK(!missed.passed() && missed.mismatches == 1 && missed.first_mismatch == hidden + 1024);
        CHECK(!pm::verify_pattern_full(*t, ow->expected, [](std::uint64_t, std::uint64_t) { return false; }).passed());
        std::vector<std::uint8_t> restore(512);
        ow->expected(hidden + 1024, restore);
        CHECK(static_cast<bool>(t->write_at(hidden + 1024, restore)));

        // Plant old data back in a sampled region: both checks must catch it.
        const std::uint64_t victim = plan.offsets[plan.offsets.size() / 2];
        std::vector<std::uint8_t> secret(512, 'S');
        CHECK(static_cast<bool>(t->write_at(victim, secret)));
        const auto bad = pm::verify_pattern(*t, plan, ow->expected);
        CHECK(!bad.passed() && bad.mismatches == 1 && bad.first_mismatch == victim);

        // Content a zero overwrite leaves behind is uniform; "changed" mode can't judge it.
        if (pattern == pm::Pattern::Zero) {
            const auto after_zero = pm::fingerprint(*t, plan);
            const auto vz = pm::verify_changed(*t, plan, after_zero.value());
            CHECK(vz.skipped > 0);
        }
        fs::remove(img);
    }
}

static void test_unchanged_is_detected(const fs::path& dir) {
    const auto img = make_image(dir, "same.img");
    auto t = open_target(img, pm::Target::Mode::Read);
    if (!t) return;
    const auto plan = pm::plan_samples(t->size(), 512, 4096, 50, 9);
    const auto before = pm::fingerprint(*t, plan);
    const auto vc = pm::verify_changed(*t, plan, before.value());  // "erase" that did nothing
    CHECK(!vc.passed() && vc.mismatches == vc.samples);

    const auto blank = dir / "blank.img";
    std::ofstream(blank, std::ios::binary).write(std::string(1 << 20, '\0').data(), 1 << 20);
    auto bt = open_target(blank, pm::Target::Mode::Read);
    const auto bplan = pm::plan_samples(bt->size(), 512, 4096, 20, 9);
    const auto bv = pm::verify_changed(*bt, bplan, pm::fingerprint(*bt, bplan).value());
    CHECK(bv.inconclusive && !bv.passed());  // never-written drive: nothing to compare
}

// The firmware-method check: canaries planted before the erase must all be gone after.
static void test_canaries(const fs::path& dir) {
    const auto img = make_image(dir, "canary.img");
    auto t = open_target(img, pm::Target::Mode::Write);
    if (!t) return;
    const auto plan = pm::plan_samples(t->size(), 512, 64 << 10, 50, 3);
    const auto canary = pm::plant_canaries(*t, plan);
    CHECK(static_cast<bool>(canary));
    if (!canary) return;

    // Firmware that "succeeds" without erasing: every canary survives.
    auto r = pm::verify_canaries_gone(*t, plan, canary.value());
    CHECK(!r.passed() && r.mismatches == r.samples && r.mode == "canary");

    // A real erase (simulated by zeroing the image): conclusive pass, even though
    // zeros are uniform and would be inconclusive for verify_changed().
    pm::OverwriteOptions zero;
    zero.pattern = pm::Pattern::Zero;
    CHECK(static_cast<bool>(pm::overwrite(*t, zero)));
    r = pm::verify_canaries_gone(*t, plan, canary.value());
    CHECK(r.passed() && r.samples == plan.offsets.size());

    // One region the "firmware" missed: caught, at sector granularity.
    std::vector<std::uint8_t> survivor(512);
    const std::uint64_t victim = plan.offsets[plan.offsets.size() / 3] + 1024;
    canary.value()(victim, survivor);
    CHECK(static_cast<bool>(t->write_at(victim, survivor)));
    r = pm::verify_canaries_gone(*t, plan, canary.value());
    CHECK(!r.passed() && r.mismatches == 1 && r.first_mismatch == victim);
}

// The apps offer Cancel only where it works: firmware erases can't be stopped.
static void test_can_cancel() {
    CHECK(pm::can_cancel(pm::Method::Overwrite));
    for (auto m : {pm::Method::NvmeSanitizeCrypto, pm::Method::NvmeSanitizeBlock, pm::Method::NvmeSanitizeOverwrite,
                   pm::Method::NvmeFormatCrypto, pm::Method::NvmeFormatUserData, pm::Method::AtaSanitizeCrypto,
                   pm::Method::AtaSanitizeBlock, pm::Method::AtaSanitizeOverwrite, pm::Method::AtaSecurityErase,
                   pm::Method::AtaSecurityEraseEnhanced}) {
        CHECK(!pm::can_cancel(m));
    }
}

static void test_cancel(const fs::path& dir) {
    const auto img = make_image(dir, "cancel.img");
    auto t = open_target(img, pm::Target::Mode::Write);
    if (!t) return;
    pm::OverwriteOptions opts;
    opts.chunk_bytes = 1 << 20;
    opts.progress = [](std::uint64_t done, std::uint64_t) { return done < (3u << 20); };
    const auto ow = pm::overwrite(*t, opts);
    CHECK(!ow && ow.error().find("cancelled") != std::string::npos);
}

static void test_run_erase_to_certificate(const fs::path& dir) {
    const auto img = make_image(dir, "full.img");
    pm::EraseJob job;
    job.target_path = img.string();
    job.device.model = "disk image";
    job.device.serial = "image:full.img";
    job.verify_samples = 64;

    const auto in = pm::run_erase(job);
    CHECK(in.sanitization.completed && in.sanitization.error.empty());
    CHECK(in.verification.passed());
    CHECK(in.device.size_bytes == kImageSize);

    const auto key = pm::SigningKey::generate();
    const auto cert = pm::sign_certificate(pm::make_certificate_body(in), key, pm::Attestation::OperatorKey);
    CHECK(cert && cert->at("result") == "sanitized");
    CHECK(cert && cert->at("verification").at("scope") == "sampled" && cert->at("verification").contains("sample_seed"));
    CHECK(cert && cert->at("verification").at("coverage") != "100%");

    // Full read-back: recorded as such, with no sample seed.
    job.full_verify = true;
    const auto full = pm::make_certificate_body(pm::run_erase(job));
    CHECK(full["result"] == "sanitized" && full["verification"]["scope"] == "full");
    CHECK(full["verification"]["coverage"] == "100%" && !full["verification"].contains("sample_seed"));
    job.method = pm::Method::NvmeFormatCrypto;  // firmware methods can't do a full read-back
    const auto fw = pm::run_erase(job);
    CHECK(!fw.sanitization.completed && fw.sanitization.error.find("full verification") != std::string::npos);
    job.method = pm::Method::Overwrite;
    job.full_verify = false;
    CHECK(pm::verify_certificate(cert.value(), key.public_raw()).trusted);

    // Experimental method without opt-in, unimplemented method, and a firmware
    // method on a non-NVMe target: all recorded as failures, never as success.
    for (const auto m : {pm::Method::NvmeSanitizeCrypto, pm::Method::AtaSecurityErase, pm::Method::NvmeFormatCrypto}) {
        job.method = m;
        const auto nope = pm::run_erase(job);
        CHECK(!nope.sanitization.completed && !nope.sanitization.error.empty());
        CHECK(pm::make_certificate_body(nope)["result"] == "failed");
    }
    CHECK(pm::run_erase(job).sanitization.level == pm::Level::Purge);  // level comes from the core, not the caller

    // Untested methods with the opt-in still fail cleanly on a target they don't
    // apply to, before touching it, and the image is left intact for other methods.
    job.allow_experimental = true;
    for (const auto m : {pm::Method::AtaSanitizeCrypto, pm::Method::AtaSanitizeOverwrite, pm::Method::NvmeSanitizeBlock}) {
        job.method = m;
        const auto r = pm::run_erase(job);
        CHECK(!r.sanitization.completed && r.sanitization.error.find("does not apply") != std::string::npos);
    }
    // A drive behind a USB bridge: ATA SANITIZE is refused even with --experimental.
    job.device.bus = pm::Bus::Usb;
    for (const auto m : {pm::Method::AtaSanitizeCrypto, pm::Method::AtaSanitizeBlock, pm::Method::AtaSanitizeOverwrite}) {
        job.method = m;
        const auto r = pm::run_erase(job);
        CHECK(!r.sanitization.completed && r.sanitization.error.find("USB bridge") != std::string::npos);
    }
    job.device.bus = pm::Bus::Unknown;

    job.method = pm::Method::Overwrite;
    CHECK(pm::run_erase(job).verification.passed());  // overwrite still works afterwards

    job.method = pm::Method::Overwrite;
    job.target_path = (dir / "missing.img").string();
    const auto missing = pm::run_erase(job);
    CHECK(!missing.sanitization.completed && pm::make_certificate_body(missing)["result"] == "failed");
}

// A certificate that can't go where it should must not be lost or left half written.
static void test_save_or_set_aside(const fs::path& dir) {
    pm::CertificateInput in;
    in.device.model = "disk image";
    const auto key = pm::SigningKey::generate();
    const auto signed_cert = pm::sign_certificate(pm::make_certificate_body(in), key, pm::Attestation::SelfAttested);
    CHECK(static_cast<bool>(signed_cert));
    if (!signed_cert) return;
    const nlohmann::json* cert = &signed_cert.value();
    const auto count = [](const fs::path& d) {
        std::error_code ec;
        return std::distance(fs::directory_iterator(d, ec), fs::directory_iterator());
    };

    // Writable folder: saved there, nothing set aside.
    const fs::path good = dir / "certs", aside = dir / "aside";
    auto s = pm::save_or_set_aside(*cert, good.string(), aside.string());
    CHECK(s.saved() && fs::path(s.path).parent_path() == good && count(aside) == 0);

    // The chosen folder can't be created (a file is in the way): kept aside instead.
    const fs::path blocked = dir / "blocked";
    std::ofstream(blocked) << "not a folder";
    s = pm::save_or_set_aside(*cert, (blocked / "certs").string(), aside.string());
    CHECK(!s.saved() && !s.error.empty() && fs::path(s.path).parent_path() == aside && count(aside) == 1);
    // Retrying while it still can't be written keeps the copy aside.
    pm::retry_save(s, *cert, (blocked / "certs").string());
    CHECK(!s.saved() && fs::exists(s.path));
    // Once the folder works, the certificate moves there and the copy aside goes.
    pm::retry_save(s, *cert, (dir / "later").string());
    CHECK(s.saved() && fs::path(s.path).parent_path() == dir / "later" && count(aside) == 0);
    std::ifstream back(s.path);
    CHECK(nlohmann::json::parse(back) == *cert);

    // A disk that fills up part way (here: a file size limit) leaves no cut-off file behind.
    std::signal(SIGXFSZ, SIG_IGN);
    rlimit old{};
    getrlimit(RLIMIT_FSIZE, &old);
    rlimit small = old;
    small.rlim_cur = 100;
    setrlimit(RLIMIT_FSIZE, &small);
    const fs::path full = dir / "full";
    s = pm::save_or_set_aside(*cert, full.string(), (dir / "full-aside").string());
    setrlimit(RLIMIT_FSIZE, &old);
    std::signal(SIGXFSZ, SIG_DFL);
    CHECK(s.path.empty() && !s.error.empty());  // both places were "full"
    CHECK(count(full) == 0 && count(dir / "full-aside") == 0);
}

int main() {
    const fs::path dir = fs::temp_directory_path() / "pm-test-erase";
    fs::remove_all(dir);
    fs::create_directories(dir);

    test_sample_plan();
    test_coverage_text();
    test_overwrite_and_verify(dir);
    test_unchanged_is_detected(dir);
    test_canaries(dir);
    test_cancel(dir);
    test_can_cancel();
    test_run_erase_to_certificate(dir);
    test_save_or_set_aside(dir);

    fs::remove_all(dir);
    return finish("erase");
}
