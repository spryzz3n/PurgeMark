// Parses synthetic IDENTIFY buffers and checks method ranking.

#include <algorithm>
#include <cstring>
#include <numeric>
#include <string>

#include "check.hpp"
#include "pm/ata.hpp"
#include "pm/methods.hpp"
#include "pm/nvme.hpp"

namespace {

// --- ATA helpers -----------------------------------------------------------

void set_word(pm::AtaIdentifyData& d, std::size_t w, std::uint16_t v) {
    d[2 * w] = static_cast<std::uint8_t>(v & 0xFF);
    d[2 * w + 1] = static_cast<std::uint8_t>(v >> 8);
}

// Inverse of the ATA string encoding: first char of each pair goes in the high byte.
void set_ata_string(pm::AtaIdentifyData& d, std::size_t first, std::size_t last, const std::string& s) {
    std::string padded = s;
    padded.resize((last - first + 1) * 2, ' ');
    for (std::size_t w = first, i = 0; w <= last; ++w, i += 2) {
        d[2 * w + 1] = static_cast<std::uint8_t>(padded[i]);
        d[2 * w] = static_cast<std::uint8_t>(padded[i + 1]);
    }
}

void seal_checksum(pm::AtaIdentifyData& d) {
    d[510] = 0xA5;
    d[511] = 0;
    const unsigned sum = std::accumulate(d.begin(), d.end() - 1, 0U);
    d[511] = static_cast<std::uint8_t>((256 - (sum & 0xFF)) & 0xFF);
}

pm::AtaIdentifyData sata_ssd() {
    pm::AtaIdentifyData d{};
    set_word(d, 0, 0x0040);
    set_ata_string(d, 10, 19, "S3Z9NB0K123456X");
    set_ata_string(d, 23, 26, "RVT02B6Q");
    set_ata_string(d, 27, 46, "Samsung SSD 860 EVO 500GB");
    set_word(d, 59, (1 << 12) | (1 << 13) | (1 << 15));  // sanitize: crypto + block
    set_word(d, 89, 1);                                    // 2 min
    set_word(d, 90, 4);                                    // 8 min
    set_word(d, 128, (1 << 0) | (1 << 5));                 // security supported, enhanced erase
    set_word(d, 217, 1);                                   // non-rotating
    seal_checksum(d);
    return d;
}

pm::AtaIdentifyData frozen_hdd() {
    pm::AtaIdentifyData d{};
    set_ata_string(d, 27, 46, "WDC WD10EZEX-08WN4A0");
    set_word(d, 89, 0x8000 | 60);                       // extended format: 120 min
    set_word(d, 128, (1 << 0) | (1 << 3) | (1 << 5));   // supported, FROZEN, enhanced
    set_word(d, 217, 7200);
    return d;  // no checksum signature: must still parse
}

// --- NVMe helpers ----------------------------------------------------------

pm::NvmeIdentifyData nvme_ctrl(std::uint32_t sanicap, std::uint8_t fna, std::uint32_t nn) {
    pm::NvmeIdentifyData d{};
    std::memset(d.data() + 4, ' ', 20 + 40 + 8);
    std::memcpy(d.data() + 4, "S5GXNX0R123456", 14);
    std::memcpy(d.data() + 24, "Samsung SSD 980 PRO 500GB", 25);
    std::memcpy(d.data() + 64, "5B2QGXA7", 8);
    d[256] = 0x02;  // OACS: Format NVM supported
    for (int i = 0; i < 4; ++i) d[328 + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(sanicap >> (8 * i));
    for (int i = 0; i < 4; ++i) d[516 + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(nn >> (8 * i));
    d[524] = fna;
    return d;
}

const pm::Candidate* find(const std::vector<pm::Candidate>& v, pm::Method m) {
    for (const auto& c : v)
        if (c.method == m) return &c;
    return nullptr;
}

}  // namespace

int main() {
    // ATA: SATA SSD with sanitize
    {
        const auto raw = sata_ssd();
        const auto r = pm::parse_ata_identify(raw);
        CHECK(static_cast<bool>(r));
        if (r) {
            CHECK(r->model == "Samsung SSD 860 EVO 500GB");
            CHECK(r->serial == "S3Z9NB0K123456X");
            CHECK(r->firmware == "RVT02B6Q");
            CHECK(r->non_rotating);
            CHECK(r->sanitize_supported && r->sanitize_crypto && r->sanitize_block && !r->sanitize_overwrite);
            CHECK(r->security_supported && !r->security_frozen && r->enhanced_erase_supported);
            CHECK(r->normal_erase_minutes == 2 && r->enhanced_erase_minutes == 8);

            pm::Device dev;
            dev.rotational = false;
            const auto m = pm::rank_methods(dev, std::nullopt, r.value());
            CHECK(!m.empty() && m.front().method == pm::Method::AtaSanitizeCrypto);
            CHECK(m.front().level == pm::Level::Purge);
            const auto* enh = find(m, pm::Method::AtaSecurityEraseEnhanced);
            CHECK(enh && enh->available && enh->level == pm::Level::Clear);  // conservative on SSDs
            const auto* ow = find(m, pm::Method::AtaSanitizeOverwrite);
            CHECK(ow && !ow->available);
            CHECK(m.back().available == false);  // unavailable ones sort last

            // Same drive in a USB enclosure: SANITIZE is listed but switched off.
            dev.bus = pm::Bus::Usb;
            const auto usb = pm::rank_methods(dev, std::nullopt, r.value());
            const auto* sc = find(usb, pm::Method::AtaSanitizeCrypto);
            CHECK(sc && !sc->available && sc->note == pm::kUsbSanitizeNote);
            CHECK(usb.front().available && !pm::is_ata_sanitize(usb.front().method));
            const auto* uow = find(usb, pm::Method::AtaSanitizeOverwrite);
            CHECK(uow && uow->note != pm::kUsbSanitizeNote);  // unsupported stays unsupported
            CHECK(pm::ata_sanitize_supported(pm::Method::AtaSanitizeCrypto, r.value()));
            CHECK(!pm::ata_sanitize_supported(pm::Method::AtaSanitizeOverwrite, r.value()));
        }
    }

    // Bytes that aren't valid UTF-8 are escaped, whichever way the drive is asked
    {
        auto raw = frozen_hdd();
        set_ata_string(raw, 10, 19, "SN\xFF" "1");
        const auto ata = pm::parse_ata_identify(raw);
        CHECK(ata && ata->serial == "SN\\xFF1");

        pm::NvmeIdentifyData ctrl{};
        std::memcpy(ctrl.data() + 4, "SN\xFF" "1", 4);
        std::memcpy(ctrl.data() + 24, "Disk\xC3", 5);
        const auto nvme = pm::parse_nvme_identify_ctrl(ctrl);
        CHECK(nvme && nvme->serial == "SN\\xFF1" && nvme->model == "Disk\\xC3");
    }

    // ATA: corrupted checksum is rejected
    {
        auto raw = sata_ssd();
        raw[100] ^= 0xFF;
        CHECK(!pm::parse_ata_identify(raw));
    }

    // ATA: frozen HDD, no sanitize
    {
        const auto raw = frozen_hdd();
        const auto r = pm::parse_ata_identify(raw);
        CHECK(static_cast<bool>(r));
        if (r) {
            CHECK(r->security_frozen && !r->non_rotating);
            CHECK(r->normal_erase_minutes == 120);
            pm::Device dev;
            dev.rotational = true;
            const auto m = pm::rank_methods(dev, std::nullopt, r.value());
            const auto* se = find(m, pm::Method::AtaSecurityErase);
            CHECK(se && !se->available && se->note.find("frozen") != std::string::npos);
            CHECK(se && se->level == pm::Level::Purge);  // HDD
            CHECK(!pm::is_ssd(dev, r.value()));
            CHECK(m.front().method == pm::Method::Overwrite);  // only thing left
        }
    }

    // SSD or HDD: either source saying SSD wins, since that only lowers the claim
    {
        auto ssd = sata_ssd();
        set_word(ssd, 59, (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15));  // overwrite too
        seal_checksum(ssd);
        const auto id = pm::parse_ata_identify(ssd).value();
        pm::Device usb;
        usb.bus = pm::Bus::Usb;
        usb.rotational = true;  // what many USB bridges report for an SSD
        CHECK(pm::is_ssd(usb, id));
        const auto m = pm::rank_methods(usb, std::nullopt, id);
        for (auto method : {pm::Method::AtaSecurityErase, pm::Method::AtaSecurityEraseEnhanced,
                            pm::Method::AtaSanitizeOverwrite}) {
            const auto* c = find(m, method);
            CHECK(c && c->level == pm::Level::Clear);
        }

        auto blank = sata_ssd();
        set_word(blank, 217, 0);  // rotation rate not reported
        seal_checksum(blank);
        const auto unreported = pm::parse_ata_identify(blank).value();
        pm::Device sata;
        sata.rotational = false;
        CHECK(pm::is_ssd(sata, unreported));
        const auto ranked = pm::rank_methods(sata, std::nullopt, unreported);
        const auto* se = find(ranked, pm::Method::AtaSecurityErase);
        CHECK(se && se->level == pm::Level::Clear);
        sata.rotational = true;
        CHECK(!pm::is_ssd(sata, unreported));
        CHECK(!pm::is_ssd(sata, std::nullopt));
        sata.rotational = false;
        CHECK(pm::is_ssd(sata, std::nullopt));
    }

    // ATA: ATAPI signature rejected
    {
        pm::AtaIdentifyData raw{};
        raw[1] = 0x80;
        CHECK(!pm::parse_ata_identify(raw));
    }

    // NVMe: full sanitize support, single namespace
    {
        const auto raw = nvme_ctrl(0b111, 0b111, 1);
        const auto r = pm::parse_nvme_identify_ctrl(raw);
        CHECK(static_cast<bool>(r));
        if (r) {
            CHECK(r->model == "Samsung SSD 980 PRO 500GB");
            CHECK(r->serial == "S5GXNX0R123456");
            CHECK(r->firmware == "5B2QGXA7");
            CHECK(r->format_supported && r->format_crypto_erase);
            CHECK(r->sanitize_crypto && r->sanitize_block && r->sanitize_overwrite);
            CHECK(r->max_namespaces == 1);
            const auto m = pm::rank_methods({}, r.value(), std::nullopt);
            CHECK(m.front().method == pm::Method::NvmeSanitizeCrypto);
            CHECK(m.front().note.empty());  // one namespace: nothing extra to warn about
        }
    }

    // NVMe: no sanitize, format-with-crypto only. NN=256 like QEMU, but only 3 active:
    // the warning must use the active count, not NN.
    {
        const auto raw = nvme_ctrl(0, 0b101, 256);
        auto r = pm::parse_nvme_identify_ctrl(raw);
        CHECK(static_cast<bool>(r));
        if (r) {
            auto id = r.value();
            CHECK(!id.sanitize_supported() && id.max_namespaces == 256);
            pm::NvmeIdentifyData list{};
            // Little-endian NSIDs 1, 2, 5 in consecutive 4-byte slots, then a zero terminator.
            list[0] = 1;
            list[4] = 2;
            list[8] = 5;
            id.active_namespaces = pm::count_active_namespaces(list);
            CHECK(id.active_namespaces == 3);
            const auto m = pm::rank_methods({}, id, std::nullopt);
            CHECK(m.front().method == pm::Method::NvmeFormatCrypto);
            CHECK(m.front().note.find("all 3 namespaces") != std::string::npos);
            const auto* ses1 = find(m, pm::Method::NvmeFormatUserData);
            CHECK(ses1 && ses1->available && ses1->level == pm::Level::Clear);
            // Every method that reaches the others says so, next to its own caveat.
            CHECK(ses1 && ses1->note.find("all 3 namespaces") != std::string::npos);
            CHECK(ses1 && ses1->note.find("Clear only") != std::string::npos);
            CHECK(pm::namespace_warning(pm::Method::NvmeFormatUserData, id) == "erases all 3 namespaces on this drive");
            CHECK(pm::namespace_warning(pm::Method::Overwrite, id).empty());

            // No namespace list: still warn, unless the controller only has room for one.
            id.active_namespaces = 0;
            CHECK(pm::namespace_warning(pm::Method::NvmeFormatCrypto, id).find("every namespace") != std::string::npos);
            id.max_namespaces = 1;
            CHECK(pm::namespace_warning(pm::Method::NvmeFormatCrypto, id).empty());

            // FNA clear: Format stays in the chosen namespace, Sanitize never does.
            id.active_namespaces = 3;
            id.format_all_namespaces = id.secure_erase_all_namespaces = false;
            id.sanitize_overwrite = true;
            CHECK(pm::namespace_warning(pm::Method::NvmeFormatCrypto, id).empty());
            const auto m2 = pm::rank_methods({}, id, std::nullopt);
            const auto* ow = find(m2, pm::Method::NvmeSanitizeOverwrite);
            CHECK(ow && ow->note.find("all 3 namespaces") != std::string::npos);
            CHECK(pm::namespace_warning(pm::Method::NvmeSanitizeOverwrite, std::nullopt).empty());
        }
    }

    // NVMe: a busy sibling namespace rules out whatever reaches the whole controller.
    {
        pm::NvmeIdentify id{};
        id.sanitize_crypto = true;
        id.sanitize_block = true;
        id.sanitize_overwrite = true;
        id.format_supported = true;
        id.format_crypto_erase = true;
        const std::vector<std::string> busy = {"nvme0n2 mounted at /data"};

        auto m = pm::rank_methods({}, id, std::nullopt, busy);
        for (const auto method : {pm::Method::NvmeSanitizeCrypto, pm::Method::NvmeSanitizeBlock,
                                  pm::Method::NvmeSanitizeOverwrite}) {
            const auto* c = find(m, method);
            CHECK(c && !c->available && c->note.find("nvme0n2 mounted") != std::string::npos);
        }
        CHECK(find(m, pm::Method::NvmeFormatCrypto)->available);  // FNA clear: stays in this namespace
        CHECK(find(m, pm::Method::Overwrite)->available);

        for (const bool bit0 : {true, false}) {
            pm::NvmeIdentify all = id;
            all.format_all_namespaces = bit0;
            all.secure_erase_all_namespaces = !bit0;
            m = pm::rank_methods({}, all, std::nullopt, busy);
            CHECK(!find(m, pm::Method::NvmeFormatCrypto)->available);
            CHECK(m.front().method == pm::Method::Overwrite);  // the only one left
        }

        m = pm::rank_methods({}, id, std::nullopt);  // nothing busy
        CHECK(find(m, pm::Method::NvmeSanitizeCrypto)->available);
    }

    // NVMe: Identify Namespace -> Format CDW10 keeps the current LBA format and PI settings
    {
        pm::NvmeIdentifyData ns{};
        ns[26] = 0x12 | 0x20;  // FLBAS: index low bits 2, MSET=1, upper bits (6:5) = 01 -> index 0x12
        ns[29] = 0x09;         // DPS: PI type 1, PIL=1
        const auto f = pm::parse_nvme_identify_ns(ns, 7);
        CHECK(f.nsid == 7 && f.lba_format == 0x12 && f.metadata_extended);
        CHECK(f.protection_type == 1 && f.protection_first);
        const std::uint32_t cdw10 = pm::nvme_format_cdw10(f, 2);
        CHECK((cdw10 & 0x0F) == 0x2);          // LBAF low
        CHECK(((cdw10 >> 4) & 1) == 1);        // MSET
        CHECK(((cdw10 >> 5) & 7) == 1);        // PI
        CHECK(((cdw10 >> 8) & 1) == 1);        // PIL
        CHECK(((cdw10 >> 9) & 7) == 2);        // SES = crypto erase
        CHECK(((cdw10 >> 12) & 3) == 1);       // LBAF high
        CHECK(pm::nvme_format_cdw10(pm::NvmeNamespaceFormat{}, 1) == (1u << 9));
    }

    // NVMe: Sanitize Status log
    {
        std::array<std::uint8_t, 512> log{};
        log[0] = 0x00;
        log[1] = 0x80;  // SPROG = 32768 -> 50%
        log[2] = 0x02;  // in progress
        auto s = pm::parse_nvme_sanitize_log(log);
        CHECK(s.progress == 32768 && !s.done());
        log[2] = 0x01;
        s = pm::parse_nvme_sanitize_log(log);
        CHECK(s.done() && s.succeeded());
        log[2] = 0x03;
        CHECK(!pm::parse_nvme_sanitize_log(log).succeeded());
        log[2] = 0x04;
        CHECK(pm::parse_nvme_sanitize_log(log).succeeded());
    }

    // ATA PASS-THROUGH(16): IDENTIFY must encode exactly as the VM-tested original
    {
        pm::AtaTaskfile tf;
        tf.command = 0xEC;
        tf.count = 1;
        tf.device = 0;
        const auto cdb = pm::ata_pt16_cdb(tf, pm::AtaProtocol::PioDataIn, false);
        const std::array<std::uint8_t, 16> want{0x85, 0x08, 0x0E, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0xEC, 0};
        CHECK(cdb == want);
    }

    // SANITIZE CRYPTO SCRAMBLE EXT: 48-bit non-data, CK_COND, signature in the LBA,
    // FAILURE MODE set so a failed sanitize can be cleared.
    {
        const auto tf = pm::ata_sanitize_taskfile(pm::AtaSanitizeAction::CryptoScramble);
        CHECK(tf.command == 0xB4 && tf.features == 0x0011 && tf.extended);
        CHECK((tf.count & 0x10) != 0);
        const auto cdb = pm::ata_pt16_cdb(tf, pm::AtaProtocol::NonData, true);
        CHECK(cdb[0] == 0x85 && cdb[1] == ((3 << 1) | 1) && cdb[2] == 0x20);
        CHECK(cdb[4] == 0x11 && cdb[6] == 0x10 && cdb[14] == 0xB4);
        // LBA bytes in PT(16) order: 31:24, 7:0, 39:32, 15:8, 47:40, 23:16 -> "Cryp" = 0x43727970
        CHECK(cdb[7] == 0x43 && cdb[8] == 0x70 && cdb[10] == 0x79 && cdb[12] == 0x72);

        const auto ow = pm::ata_sanitize_taskfile(pm::AtaSanitizeAction::Overwrite);
        CHECK(ow.features == 0x0014 && ((ow.lba >> 32) & 0xFFFF) == 0x4F57 && (ow.count & 0x0F) == 1);
        CHECK(pm::ata_sanitize_taskfile(pm::AtaSanitizeAction::BlockErase).lba == 0x426B4572);
        CHECK(pm::ata_sanitize_status_taskfile(true).count == 1 && pm::ata_sanitize_status_taskfile(false).count == 0);
    }

    // ATA Status Return descriptor (descriptor-format sense) -> registers -> sanitize status
    {
        std::array<std::uint8_t, 22> sense{};
        sense[0] = 0x72;
        sense[1] = 0x01;  // RECOVERED ERROR: "ATA pass through information available"
        sense[7] = 14;    // additional length
        auto d = std::span(sense).subspan(8);
        d[0] = 0x09;
        d[1] = 0x0C;
        d[2] = 0x01;          // EXTEND
        d[4] = 0x40;          // COUNT(15:8): bit 14 = in progress
        d[7] = 0x00;          // LBA(7:0)
        d[9] = 0x80;          // LBA(15:8) -> progress 0x8000
        d[13] = 0x50;         // STATUS: DRDY | DSC, no ERR
        auto regs = pm::parse_ata_sense(sense);
        CHECK(regs && regs->count == 0x4000 && (regs->lba & 0xFFFF) == 0x8000 && !regs->has_error());
        auto st = pm::parse_ata_sanitize_status(*regs);
        CHECK(st.in_progress && !st.completed_ok && st.progress == 0x8000);

        d[4] = 0x80;  // bit 15: completed without error
        d[9] = 0xFF;
        d[7] = 0xFF;
        st = pm::parse_ata_sanitize_status(*pm::parse_ata_sense(sense));
        CHECK(st.completed_ok && !st.in_progress && !st.failed);

        d[13] = 0x51;  // ERR: last sanitize failed
        CHECK(pm::parse_ata_sanitize_status(*pm::parse_ata_sense(sense)).failed);
    }

    // Fixed-format sense: upper COUNT byte is lost, progress indicator is the fallback
    {
        std::array<std::uint8_t, 18> sense{};
        sense[0] = 0x70;
        sense[2] = 0x01;
        sense[4] = 0x50;  // STATUS
        sense[8] = 0x40;  // COUNT UPPER NONZERO
        sense[9] = 0x00;
        sense[10] = 0x20;  // progress 0x2000
        auto regs = pm::parse_ata_sense(sense);
        CHECK(regs && !regs->upper_bytes_known);
        CHECK(pm::parse_ata_sanitize_status(*regs).in_progress);
        sense[9] = 0xFF;
        sense[10] = 0xFF;  // no operation running
        CHECK(pm::parse_ata_sanitize_status(*pm::parse_ata_sense(sense)).completed_ok);
        sense[8] = 0x00;  // nothing in the upper byte: not a success
        CHECK(!pm::parse_ata_sanitize_status(*pm::parse_ata_sense(sense)).completed_ok);
    }

    // Capacity words, and which native-max command each kind of drive gets
    {
        auto raw = frozen_hdd();  // a 1 TB disk: 1953525168 sectors
        set_word(raw, 82, 1 << 10);                       // HPA supported
        set_word(raw, 83, (1 << 10) | (1 << 11));         // 48-bit, DCO supported
        set_word(raw, 100, 0x6DB0);
        set_word(raw, 101, 0x7470);                       // 0x74706DB0 = 1953525168
        const auto id = pm::parse_ata_identify(raw);
        CHECK(id && id->lba48 && id->hpa_supported && id->dco_supported && !id->amac_supported);
        CHECK(id && id->user_sectors == 1953525168ULL);
        CHECK(id && pm::ata_native_max_taskfile(id.value()).command == 0x27 && pm::ata_native_max_taskfile(id.value()).extended);

        set_word(raw, 119, 0x4000 | (1 << 8));            // Accessible Max Address (ACS-3)
        CHECK(pm::ata_native_max_taskfile(pm::parse_ata_identify(raw).value()).command == 0x78);
        set_word(raw, 119, 1 << 8);                       // word not marked valid: ignored
        CHECK(pm::ata_native_max_taskfile(pm::parse_ata_identify(raw).value()).command == 0x27);

        auto old = frozen_hdd();                          // 28-bit only
        set_word(old, 60, 0x0000);
        set_word(old, 61, 0x0100);                        // 16777216 sectors
        const auto oid = pm::parse_ata_identify(old);
        CHECK(oid && !oid->lba48 && oid->user_sectors == 16777216ULL);
        CHECK(oid && pm::ata_native_max_taskfile(oid.value()).command == 0xF8 && !pm::ata_native_max_taskfile(oid.value()).extended);
    }

    // Native max from the returned registers
    {
        pm::AtaRegisters full;  // descriptor sense: all 48 bits
        full.lba = 1953525167ULL;
        auto n = pm::parse_native_max(full, true);
        CHECK(n.exact && n.max_lba == 1953525167ULL);

        pm::AtaRegisters fixed;  // fixed sense: low 24 bits only, upper flagged nonzero
        fixed.upper_bytes_known = false;
        fixed.lba_upper_nonzero = true;
        fixed.lba = 1953525167ULL & 0xFFFFFF;
        n = pm::parse_native_max(fixed, true);
        CHECK(!n.exact && n.max_lba == (1953525167ULL & 0xFFFFFF));
        fixed.lba_upper_nonzero = false;  // a small drive: nothing above bit 23
        CHECK(pm::parse_native_max(fixed, true).exact);

        pm::AtaRegisters r28;  // 28-bit: LBA 27:24 in DEVICE
        r28.upper_bytes_known = false;
        r28.lba = 0xFFFFFF;
        r28.device = 0x40 | 0x0F;
        CHECK(pm::parse_native_max(r28, false).max_lba == 0x0FFFFFFFULL);

        std::array<std::uint8_t, 18> sense{};  // the flag comes from byte 8 bit 5
        sense[0] = 0x70;
        sense[8] = 0x20;
        CHECK(pm::parse_ata_sense(sense)->lba_upper_nonzero);
    }

    // Hidden areas
    {
        pm::AtaIdentify id;
        id.user_sectors = 1000;  // visible LBAs 0..999
        CHECK(!pm::hidden_area(id));
        id.native_max = pm::AtaIdentify::NativeMax{999, true};
        CHECK(!pm::hidden_area(id));
        id.native_max = pm::AtaIdentify::NativeMax{1999, true};
        auto h = pm::hidden_area(id);
        CHECK(h && h->hpa && !h->dco && h->size_known && h->sectors == 1000);
        CHECK(h && pm::describe(*h).find("1000 sectors") != std::string::npos);

        id.native_max = pm::AtaIdentify::NativeMax{999 + (1 << 24), false};  // low bits match: can't tell
        CHECK(!pm::hidden_area(id));
        id.native_max = pm::AtaIdentify::NativeMax{1999, false};  // low bits differ: hidden, size unknown
        h = pm::hidden_area(id);
        CHECK(h && h->hpa && !h->size_known && pm::describe(*h).find("unknown") != std::string::npos);
        id.dco_max_lba = 4999;  // the factory max bounds it
        h = pm::hidden_area(id);
        CHECK(h && h->hpa && h->dco && h->size_known && h->sectors == 4000);

        id.native_max = pm::AtaIdentify::NativeMax{999, true};  // DCO alone
        h = pm::hidden_area(id);
        CHECK(h && !h->hpa && h->dco && h->sectors == 4000);
        id.dco_max_lba = 999;
        CHECK(!pm::hidden_area(id));
    }

    // DCO IDENTIFY data
    {
        pm::AtaIdentifyData dco{};
        set_word(dco, 0, 0x0002);
        set_word(dco, 3, 0x6DAF);
        set_word(dco, 4, 0x7470);  // max LBA 1953525167
        CHECK(pm::parse_dco_identify(dco) && pm::parse_dco_identify(dco).value() == 1953525167ULL);
        seal_checksum(dco);
        CHECK(static_cast<bool>(pm::parse_dco_identify(dco)));
        dco[10] ^= 1;
        CHECK(!pm::parse_dco_identify(dco));
        CHECK(!pm::parse_dco_identify(pm::AtaIdentifyData{}));
    }

    // A hidden area switches every method off, overwrite included
    {
        auto id = pm::parse_ata_identify(sata_ssd()).value();
        id.user_sectors = 976773168;
        id.native_max = pm::AtaIdentify::NativeMax{976773167 + 2048, true};
        pm::Device dev;
        dev.rotational = false;
        const auto m = pm::rank_methods(dev, std::nullopt, id);
        CHECK(!m.empty() && std::none_of(m.begin(), m.end(), [](const pm::Candidate& c) { return c.available; }));
        CHECK(std::all_of(m.begin(), m.end(), [](const pm::Candidate& c) { return c.note.find("HPA") != std::string::npos; }));
        id.native_max = pm::AtaIdentify::NativeMax{976773167, true};
        CHECK(pm::rank_methods(dev, std::nullopt, id).front().available);
    }

    // An HPA that couldn't be ruled out is flagged; either maximum settles it
    {
        pm::AtaIdentify id;
        id.user_sectors = 1953525168;
        CHECK(!pm::hidden_area_unchecked(id));  // no HPA support, nothing to check
        id.hpa_supported = true;
        CHECK(pm::hidden_area_unchecked(id));
        id.native_max = pm::AtaIdentify::NativeMax{1953525167, false};  // low 24 bits aren't proof
        CHECK(pm::hidden_area_unchecked(id));
        id.native_max = pm::AtaIdentify::NativeMax{1953525167, true};
        CHECK(!pm::hidden_area_unchecked(id));
        id.native_max.reset();
        id.dco_max_lba = 1953525167;  // a USB hard drive that only answered DCO IDENTIFY
        CHECK(!pm::hidden_area_unchecked(id) && !pm::hidden_area(id));
        id.user_sectors = 20971520;  // the same drive with an HPA: found, not merely unchecked
        CHECK(!pm::hidden_area_unchecked(id) && pm::hidden_area(id));
        pm::AtaIdentify amac;
        amac.user_sectors = 1000;
        amac.amac_supported = true;
        CHECK(pm::hidden_area_unchecked(amac));

        // A DCO is only ruled out by the factory max, even when the native max is known.
        pm::AtaIdentify dco;
        dco.user_sectors = 1953525168;
        dco.dco_supported = true;
        CHECK(pm::hidden_area_unchecked(dco));  // DCO but no HPA support, DCO IDENTIFY failed
        dco.hpa_supported = true;
        dco.native_max = pm::AtaIdentify::NativeMax{1953525167, true};
        CHECK(pm::hidden_area_unchecked(dco));  // native max matches, but a DCO lowers that too
        dco.dco_max_lba = 1953525167;
        CHECK(!pm::hidden_area_unchecked(dco) && !pm::hidden_area(dco));
        dco.dco_max_lba = 2000000000;
        CHECK(!pm::hidden_area_unchecked(dco) && pm::hidden_area(dco));  // found, so blocked instead
        dco.dco_max_lba.reset();
        dco.user_sectors = 0;
        CHECK(pm::hidden_area_unchecked(dco));
    }

    // Garbage sense data never parses into registers
    {
        std::array<std::uint8_t, 8> junk{0x72, 0x05, 0x24, 0, 0, 0, 0, 40};  // length beyond buffer
        CHECK(!pm::parse_ata_sense(junk));
        CHECK(!pm::parse_ata_sense(std::span<const std::uint8_t>{}));
    }

    // Method IDs round-trip, and support levels are as documented
    for (int i = 0; i <= static_cast<int>(pm::Method::Overwrite); ++i) {
        const auto m = static_cast<pm::Method>(i);
        CHECK(pm::method_from_id(pm::method_id(m)) == m);
    }
    CHECK(!pm::method_from_id("rm-rf"));
    CHECK(pm::support(pm::Method::NvmeFormatCrypto) == pm::Support::Implemented);
    CHECK(pm::support(pm::Method::NvmeSanitizeCrypto) == pm::Support::Experimental);
    CHECK(pm::support(pm::Method::AtaSanitizeBlock) == pm::Support::Experimental);
    CHECK(pm::support(pm::Method::AtaSecurityErase) == pm::Support::NotImplemented);

    // NVMe: empty data rejected
    {
        pm::NvmeIdentifyData raw{};
        CHECK(!pm::parse_nvme_identify_ctrl(raw));
    }

    // No identify data at all (virtio): overwrite only, Clear
    {
        pm::Device dev;
        const auto m = pm::rank_methods(dev, std::nullopt, std::nullopt);
        CHECK(m.size() == 1 && m[0].method == pm::Method::Overwrite && m[0].level == pm::Level::Clear);
    }

    return finish("identify");
}
