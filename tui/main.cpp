// purgemark: the full-screen terminal UI the live ISO boots into.
//
//   drive list ──Enter──▶ erase setup ──confirm──▶ progress ──▶ result
//        ▲                     │ Esc                               │ Enter
//        └─────────────────────┴───────────────────────────────────┘

#include <unistd.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <ftxui/component/component.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>

#include "pm/certificate.hpp"
#include "pm/device.hpp"
#include "pm/erase.hpp"
#include "pm/probe.hpp"
#include "pm/safety.hpp"
#include "pm/text.hpp"

using namespace ftxui;
namespace fs = std::filesystem;

namespace {

struct Options {
    std::string out_dir = "certificates";
    std::string key_path;
    bool include_loop = false;  // list loop devices too, for testing without spare disks
    bool experimental = false;  // offer methods not yet validated on real hardware
    bool kiosk = false;         // running as the live ISO's UI: offer power-off
    bool ascii = false;         // ASCII symbols only
};

// The Linux text console's font has no ✓ ● ◉ ○ etc. (they render as the same
// diamond, so a radio button's state becomes unreadable). Use ASCII there.
struct Glyphs {
    const char* ok;
    const char* bad;
    const char* warn;
    const char* available;
    const char* unavailable;
    const char* radio_on;
    const char* radio_off;
};
constexpr Glyphs kUnicode{"✓ ", "✗ ", "! ", "● ", "○ ", "◉ ", "○ "};
constexpr Glyphs kAscii{"[ok] ", "[x] ", "[!] ", "* ", "- ", "(*) ", "( ) "};
const Glyphs* g = &kUnicode;
bool g_ascii = false;

// Radiobox whose markers come from the active glyph set.
Component Choice(std::vector<std::string>* labels, int* selected) {
    RadioboxOption option;
    option.transform = [](const EntryState& s) {
        auto label = text(s.label);
        if (s.active) label |= bold;
        if (s.focused) label |= inverted;
        return hbox({text(s.state ? g->radio_on : g->radio_off), label});
    };
    return Radiobox(labels, selected, option);
}

Element progress_bar(float fraction) {
    if (!g_ascii) return gauge(fraction);
    constexpr int kWidth = 60;
    const int filled = static_cast<int>(fraction * kWidth);
    return text("[" + std::string(static_cast<std::size_t>(filled), '#') +
                std::string(static_cast<std::size_t>(kWidth - filled), '.') + "]");
}

std::string human_size(std::uint64_t bytes) {
    static constexpr const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB", "PiB"};
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1024.0 && u < 5) {
        v /= 1024.0;
        ++u;
    }
    char buf[32];
    std::snprintf(buf, sizeof buf, u == 0 ? "%.0f %s" : "%.1f %s", v, units[u]);
    return buf;
}

std::string or_dash(const std::string& s) { return s.empty() ? "-" : s; }

std::vector<pm::Device> discover(bool include_loop) {
    auto devices = pm::list_devices();
    if (include_loop) {
        std::error_code ec;
        for (const auto& e : fs::directory_iterator("/sys/block", ec)) {
            const auto name = e.path().filename().string();
            if (name.rfind("loop", 0) != 0) continue;
            if (auto d = pm::find_device(name)) devices.push_back(*d);
        }
    }
    return devices;
}

// FTXUI's Radiobox and Menu use Tab to cycle their own items, which traps focus
// in a form. This wrapper hands Tab to the parent container so it moves focus.
class PassTab : public ComponentBase {
public:
    explicit PassTab(Component child) { Add(std::move(child)); }
    bool OnEvent(Event e) override {
        if (e == Event::Tab || e == Event::TabReverse) return false;
        return ComponentBase::OnEvent(e);
    }
};

// The text the operator must type to confirm: the serial when known.
std::string confirm_token(const pm::Device& d) { return d.serial.empty() ? d.name : d.serial; }

class App {
public:
    explicit App(Options opts) : opts_(std::move(opts)) {}

    int run() {
        refresh();
        auto screen = ScreenInteractive::Fullscreen();
        screen_ = &screen;
        auto root = Container::Tab({list_screen(), setup_screen(), progress_screen(), result_screen()}, &page_);
        screen.Loop(root);
        // Ctrl+C, or a closed terminal, ends the screen even in the middle of an erase.
        if (erasing_) return finish_after_screen();
        if (worker_.joinable()) worker_.join();
        return 0;
    }

    bool power_off_requested() const { return power_off_; }

private:
    enum Page { kList, kSetup, kProgress, kResult };

    // --- state -------------------------------------------------------------
    Options opts_;
    ScreenInteractive* screen_ = nullptr;
    int page_ = kList;
    bool power_off_armed_ = false;  // kiosk: first 'p' arms, second 'p' powers off
    bool power_off_ = false;

    std::vector<pm::ProbeResult> drives_;
    std::vector<std::string> drive_labels_;
    int selected_ = 0;

    std::vector<pm::Method> method_choices_;
    std::vector<std::string> method_labels_;
    int method_ = 0;
    bool show_pattern_ = true;
    pm::Method running_method_ = pm::Method::Overwrite;

    int pattern_ = 0;
    std::vector<std::string> pattern_labels_ = {"Random data (recommended)", "Zeros"};
    int verify_scope_ = 0;
    std::vector<std::string> verify_labels_ = {"Sample about 1000 regions (quick)",
                                               "Whole disk (takes about as long as the overwrite)"};
    std::string operator_name_;
    std::string confirm_text_;
    std::string setup_error_;

    std::atomic<std::uint64_t> done_{0};
    std::atomic<std::uint64_t> total_{1};
    std::atomic<bool> cancel_{false};
    std::atomic<bool> erasing_{false};
    std::atomic<bool> verifying_{false};
    std::chrono::steady_clock::time_point started_;
    // When the read-back started, so a full one gets its own rate and ETA.
    std::atomic<std::chrono::steady_clock::rep> verify_started_{0};
    bool full_verify_running_ = false;
    std::thread worker_;

    std::mutex result_mu_;
    pm::CertificateInput result_;
    std::optional<nlohmann::json> cert_;  // the signed certificate, kept for a retry
    pm::CertificateSave cert_save_;
    std::string cert_error_;  // the certificate couldn't be signed
    std::string key_note_;

    const pm::ProbeResult* current() const {
        return selected_ >= 0 && selected_ < static_cast<int>(drives_.size()) ? &drives_[static_cast<std::size_t>(selected_)]
                                                                            : nullptr;
    }

    void refresh() {
        drives_.clear();
        drive_labels_.clear();
        for (const auto& d : discover(opts_.include_loop)) drives_.push_back(pm::probe(d));
        for (const auto& r : drives_) {
            char line[160];
            std::snprintf(line, sizeof line, "%-9s %10s  %-28.28s %s", r.device.name.c_str(),
                          human_size(r.device.size_bytes).c_str(), or_dash(r.device.model).c_str(),
                          r.blockers.empty() ? "" : "[in use]");
            drive_labels_.emplace_back(line);
        }
        selected_ = std::min(selected_, std::max(0, static_cast<int>(drives_.size()) - 1));
    }

    // --- screen 1: drive list -------------------------------------------------
    Component list_screen() {
        auto menu = Menu(&drive_labels_, &selected_);
        auto view = Renderer(menu, [this, menu] {
            Elements detail;
            if (const auto* r = current()) detail = drive_detail(*r);
            else detail.push_back(text("No drives found.") | dim);

            return vbox({
                       header("Select a drive"),
                       hbox({
                           window(text(" Drives "), menu->Render() | vscroll_indicator | frame) |
                               size(WIDTH, EQUAL, 64),
                           window(text(" Details "), vbox(std::move(detail))) | flex,
                       }) | flex,
                       power_off_armed_
                           ? text(" Press p again to power off, any other key to cancel") | bold | color(Color::Yellow)
                           : footer(opts_.kiosk ? "↑/↓ select   Enter erase   r rescan   p power off"
                                                : "↑/↓ select   Enter erase   r rescan   q quit"),
                   }) |
                   flex;
        });
        return CatchEvent(view, [this](Event e) {
            if (opts_.kiosk && e == Event::Character('p')) {
                if (power_off_armed_) {
                    power_off_ = true;
                    screen_->Exit();
                } else {
                    power_off_armed_ = true;
                }
                return true;
            }
            if (power_off_armed_ && e.is_character()) power_off_armed_ = false;
            if (e == Event::Character('q')) {
                screen_->Exit();
                return true;
            }
            if (e == Event::Character('r')) {
                refresh();
                return true;
            }
            if (e == Event::Return) {
                start_setup();
                return true;
            }
            return false;
        });
    }

    Elements drive_detail(const pm::ProbeResult& r) {
        const auto& d = r.device;
        Elements el = {
            text(or_dash(d.model)) | bold,
            text(d.path + "  ·  " + human_size(d.size_bytes) + "  ·  " + pm::to_string(d.bus) + "  ·  " +
                 (d.rotational ? "HDD" : "SSD")),
            text("serial " + or_dash(d.serial) + "   firmware " + or_dash(d.firmware)) | dim,
            separator(),
        };
        if (r.blockers.empty()) {
            el.push_back(text(std::string(g->ok) + "No blockers: this drive can be erased") | color(Color::GreenLight));
        } else {
            for (const auto& b : r.blockers) el.push_back(text(g->bad + b) | color(Color::RedLight));
        }
        if (r.ata && r.ata->security_frozen) {
            el.push_back(text(std::string(g->warn) + "Security-frozen: suspend and resume to unlock ATA erase") |
                         color(Color::Yellow));
        }
        if (d.hidden_area_unchecked) {
            el.push_back(paragraph(std::string(g->warn) + pm::kHiddenAreaUncheckedNote) | color(Color::Yellow));
        }
        if (!r.identify_error.empty()) el.push_back(paragraph("identify: " + r.identify_error) | dim);
        el.push_back(separator());
        el.push_back(text("Erase methods, best first") | bold);
        for (const auto& m : r.methods) {
            auto row = hbox({
                text(m.available ? g->available : g->unavailable),
                text(pm::to_string(m.method)) | size(WIDTH, EQUAL, 40),
                text(pm::to_string(m.level)) | size(WIDTH, EQUAL, 7) |
                    color(m.level == pm::Level::Purge ? Color::GreenLight : Color::Yellow),
            });
            el.push_back(m.available ? row : row | dim);
            if (!m.note.empty()) el.push_back(text("    " + m.note) | dim);
        }
        return el;
    }

    bool runnable(pm::Method m) const {
        const auto s = pm::support(m);
        return s == pm::Support::Implemented || (s == pm::Support::Experimental && opts_.experimental);
    }

    void start_setup() {
        const auto* r = current();
        if (!r || !r->blockers.empty()) return;
        method_choices_.clear();
        method_labels_.clear();
        for (const auto& c : r->methods) {
            if (!c.available || !runnable(c.method)) continue;
            method_choices_.push_back(c.method);
            std::string label = pm::to_string(c.method) + "  [" + pm::to_string(c.level) + "]";
            if (pm::support(c.method) == pm::Support::Experimental) label += "  (untested)";
            method_labels_.push_back(label);
        }
        if (method_choices_.empty()) return;
        // Preselect the best tested method; untested ones run only when picked on purpose.
        method_ = 0;
        for (std::size_t i = 0; i < method_choices_.size(); ++i) {
            if (pm::support(method_choices_[i]) == pm::Support::Implemented) {
                method_ = static_cast<int>(i);
                break;
            }
        }
        verify_scope_ = 0;
        operator_name_.clear();
        confirm_text_.clear();
        setup_error_.clear();
        page_ = kSetup;
    }

    // --- screen 2: erase setup ---------------------------------------------------
    Component setup_screen() {
        auto methods = Make<PassTab>(Choice(&method_labels_, &method_));
        auto patterns = Maybe(Make<PassTab>(Choice(&pattern_labels_, &pattern_)), &show_pattern_);
        auto scope = Maybe(Make<PassTab>(Choice(&verify_labels_, &verify_scope_)), &show_pattern_);
        auto op = Input(&operator_name_, "optional");
        auto confirm = Input(&confirm_text_, "type the serial shown above");
        auto erase = Button(" ERASE ", [this] { start_erase(); }, ButtonOption::Simple());
        auto back = Button(" Back ", [this] { page_ = kList; }, ButtonOption::Simple());
        auto form = Container::Vertical({methods, patterns, scope, op, confirm, Container::Horizontal({erase, back})});

        auto view = Renderer(form, [=, this] {
            const auto* r = current();
            if (!r || method_choices_.empty()) return text("");
            const auto& d = r->device;
            const pm::Method chosen = method_choices_[static_cast<std::size_t>(method_)];
            show_pattern_ = chosen == pm::Method::Overwrite;
            const std::string reach = pm::namespace_warning(chosen, r->nvme);
            const char* how = chosen == pm::Method::Overwrite
                                  ? "Single pass, then read-back verification."
                                  : "Drive firmware erases itself. Canaries planted first must be gone afterwards.";
            return vbox({
                       header("Confirm erase"),
                       window(text(" Target "),
                              vbox({
                                  text(or_dash(d.model) + "  " + human_size(d.size_bytes)) | bold,
                                  text(d.path + "   serial " + or_dash(d.serial)),
                                  d.hidden_area_unchecked
                                      ? paragraph(std::string(g->warn) + pm::kHiddenAreaUncheckedNote) | color(Color::Yellow)
                                      : emptyElement(),
                              })),
                       window(text(" Method "),
                              vbox({
                                  methods->Render(),
                                  text(how) | dim,
                                  reach.empty() ? emptyElement()
                                                : paragraph(g->warn + reach) | color(Color::Yellow),
                                  show_pattern_ ? vbox({separator(), text("Overwrite pattern"), patterns->Render(),
                                                        separator(), text("Read back afterwards"), scope->Render()})
                                                : text(""),
                              })),
                       window(text(" Certificate "),
                              vbox({
                                  hbox({text("Operator  "), op->Render() | flex}),
                                  text(opts_.key_path.empty() ? "Signed with a one-off key (self-attested)"
                                                              : "Signed with operator key " + opts_.key_path) |
                                      dim,
                                  text("Saved to " + opts_.out_dir) | dim,
                              })),
                       window(text(" ALL DATA ON THIS DRIVE WILL BE DESTROYED ") | color(Color::RedLight),
                              vbox({
                                  hbox({text("Type "), text(confirm_token(d)) | bold, text(" to confirm: "),
                                        confirm->Render() | flex}),
                                  text(setup_error_) | color(Color::RedLight),
                              })),
                       hbox({erase->Render() | color(Color::RedLight), text("  "), back->Render()}),
                       filler(),
                       footer("Tab/↑/↓ move   Enter activate   Esc back"),
                   }) |
                   flex;
        });
        return CatchEvent(view, [this](Event e) {
            if (e == Event::Escape) {
                page_ = kList;
                return true;
            }
            return false;
        });
    }

    void start_erase() {
        const auto* r = current();
        if (!r) return;
        if (confirm_text_ != confirm_token(r->device)) {
            setup_error_ = "Confirmation does not match. Nothing was written.";
            return;
        }
        if (!pm::is_valid_utf8(operator_name_)) {
            setup_error_ = "The operator name is not valid UTF-8. Nothing was written.";
            return;
        }
        // Re-check right before writing: the drive may have been swapped or mounted meanwhile.
        const auto fresh = pm::find_device(r->device.name);
        if (!fresh || pm::drive_changed(r->device, *fresh)) {
            setup_error_ = "The drive was swapped or removed after the scan. Nothing was written. Rescan and try again.";
            return;
        }
        if (!pm::erase_blockers(*fresh).empty()) {
            setup_error_ = "Drive is now in use. Rescan and try again.";
            return;
        }

        std::optional<pm::SigningKey> key;
        auto attestation = pm::Attestation::SelfAttested;
        if (!opts_.key_path.empty()) {
            auto k = pm::SigningKey::load_private_pem(opts_.key_path);
            if (!k) {
                setup_error_ = k.error();
                return;
            }
            key = k.value();
            attestation = pm::Attestation::OperatorKey;
        } else {
            key = pm::SigningKey::generate();
        }

        pm::EraseJob job;
        job.target_path = r->device.path;
        job.device = r->device;
        job.method = method_choices_[static_cast<std::size_t>(method_)];
        job.allow_experimental = opts_.experimental;
        job.pattern = pattern_ == 0 ? pm::Pattern::Random : pm::Pattern::Zero;
        job.full_verify = job.method == pm::Method::Overwrite && verify_scope_ == 1;
        full_verify_running_ = job.full_verify;
        running_method_ = job.method;
        job.progress = [this](std::uint64_t done, std::uint64_t total) {
            done_ = done;
            total_ = total;
            if (done == total && !verifying_) {
                verify_started_ = std::chrono::steady_clock::now().time_since_epoch().count();
                verifying_ = true;
            }
            screen_->PostEvent(Event::Custom);
            return !cancel_.load();
        };

        done_ = 0;
        total_ = std::max<std::uint64_t>(1, r->device.size_bytes);
        cancel_ = false;
        verifying_ = false;
        started_ = std::chrono::steady_clock::now();
        page_ = kProgress;
        erasing_ = true;

        if (worker_.joinable()) worker_.join();
        worker_ = std::thread([this, job, key = *key, attestation, op = operator_name_] {
            pm::CertificateInput input;
            std::optional<nlohmann::json> signed_cert;
            pm::CertificateSave save;
            std::string error;
            // An exception escaping a std::thread would terminate the whole kiosk.
            try {
                input = pm::run_erase(job);
                input.operator_name = op;
                const auto cert = pm::sign_certificate(pm::make_certificate_body(input), key, attestation);
                if (!cert) {
                    error = cert.error();
                } else {
                    // Kept until it's saved: the erase may have taken hours and can't be redone.
                    signed_cert = cert.value();
                    save = pm::save_or_set_aside(*signed_cert, opts_.out_dir);
                }
            } catch (const std::exception& e) {
                error = std::string("internal error: ") + e.what();
            } catch (...) {
                error = "internal error";
            }
            {
                std::lock_guard lock(result_mu_);
                result_ = std::move(input);
                cert_ = std::move(signed_cert);
                cert_save_ = save;
                cert_error_ = error;
                key_note_ = (attestation == pm::Attestation::OperatorKey ? "operator key " : "self-attested key ") +
                            pm::key_id(key.public_raw());
            }
            erasing_ = false;
            screen_->Post([this] { page_ = kResult; });
            screen_->PostEvent(Event::Custom);
        });
    }

    // The screen is gone but the erase isn't: say so, stop it if it can be stopped,
    // wait for it and print where the certificate went. Without this the terminal
    // just sat blank until the erase ended, which can be hours.
    int finish_after_screen() {
        // Another Ctrl+C would kill us and lose the certificate.
        std::signal(SIGINT, SIG_IGN);
        if (pm::can_cancel(running_method_)) {
            cancel_ = true;
            std::cout << "Stopping the overwrite. The drive will be left partially erased.\n";
        } else {
            std::cout << pm::kNoCancelNote << "\nWaiting for it to finish...\n";
        }
        std::cout.flush();
        worker_.join();

        std::lock_guard lock(result_mu_);
        const auto& s = result_.sanitization;
        const bool erased = s.completed && result_.verification.passed();
        std::cout << (erased ? "Erase finished and verified.\n"
                             : "Erase did not complete" + (s.error.empty() ? "" : ": " + s.error) + "\n");
        if (!cert_) {
            std::cout << "Certificate not created: " << cert_error_ << "\n";
        } else if (cert_save_.saved()) {
            std::cout << "Certificate: " << cert_save_.path << "\n";
        } else {
            std::cout << "Certificate not saved to " << opts_.out_dir << ": " << cert_save_.error << "\n"
                      << (cert_save_.path.empty() ? "It could not be kept anywhere else either.\n"
                                                  : "Kept at " + cert_save_.path + " until power-off.\n");
        }
        return erased && cert_save_.saved() ? 0 : 1;
    }

    // --- screen 3: progress --------------------------------------------------------
    Component progress_screen() {
        // Takes `focused` so it can have focus: the page container passes keys only to a focusable page.
        auto view = Renderer([this](bool /*focused*/) {
            const double done = static_cast<double>(done_.load());
            const double total = static_cast<double>(total_.load());
            // A full read-back starts again from zero; time it from when it began.
            const bool reading_back = verifying_ && full_verify_running_;
            const auto since = reading_back ? std::chrono::steady_clock::time_point(
                                                  std::chrono::steady_clock::duration(verify_started_.load()))
                                            : started_;
            const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - since).count();
            const double rate = secs > 0 && !(reading_back && done >= total) ? done / secs : 0;
            const long eta = rate > 0 ? static_cast<long>((total - done) / rate) : 0;
            char stats[128];
            // Firmware erases report a fraction done, not bytes, so they have no speed to show.
            if (running_method_ == pm::Method::Overwrite) {
                std::snprintf(stats, sizeof stats, "%.1f%%   %s/s   ETA %ldm%02lds", 100.0 * done / total,
                              human_size(static_cast<std::uint64_t>(rate)).c_str(), eta / 60, eta % 60);
            } else {
                std::snprintf(stats, sizeof stats, "%.1f%%", 100.0 * done / total);
            }
            const auto* r = current();
            return vbox({
                       header("Erasing"),
                       window(text(" " + (r ? r->device.path + "  " + or_dash(r->device.model) : "") + " "),
                              vbox({
                                  text(!verifying_            ? pm::to_string(running_method_) + "..."
                                       : full_verify_running_ ? "Verifying: reading back the whole disk..."
                                                              : "Verifying: reading back sampled regions..."),
                                  progress_bar(static_cast<float>(done / total)) | color(Color::Cyan),
                                  text(stats),
                              })),
                       text(cancel_ ? "Cancelling..." : "") | color(Color::Yellow),
                       filler(),
                       pm::can_cancel(running_method_) ? footer("Esc cancel (the drive will be left partially erased)")
                                                       : footer(pm::kNoCancelNote),
                   }) |
                   flex;
        });
        return CatchEvent(view, [this](Event e) {
            // A firmware erase can't be stopped; its footer says so.
            if (e == Event::Escape && pm::can_cancel(running_method_)) {
                cancel_ = true;
                return true;
            }
            return true;  // swallow everything else while writing
        });
    }

    // --- screen 4: result -------------------------------------------------------------
    Component result_screen() {
        // Takes `focused` so it can have focus: the page container passes keys only to a focusable page.
        auto view = Renderer([this](bool /*focused*/) {
            std::lock_guard lock(result_mu_);
            const auto& s = result_.sanitization;
            const auto& v = result_.verification;
            const bool erased = s.completed && v.passed();
            const bool saved = cert_save_.saved();
            Elements el = {
                text(!erased  ? std::string(g->bad) + "Erase did not complete successfully"
                     : saved ? std::string(g->ok) + "Drive sanitized and verified"
                             : std::string(g->warn) + "Drive sanitized and verified, but the certificate was not saved") |
                    bold |
                    color(!erased ? Color::RedLight : saved ? Color::GreenLight : Color::Yellow),
                separator(),
                text("Method        " + pm::to_string(s.method) + " (NIST " + pm::to_string(s.level) + ")"),
            };
            if (s.bytes_written) el.push_back(text("Written       " + human_size(s.bytes_written)));
            if (!s.error.empty()) el.push_back(text("Error         " + s.error) | color(Color::RedLight));
            if (s.completed) {
                el.push_back(text("Verification  " + std::string(v.passed() ? "passed" : "FAILED") + ", " +
                                  (v.full ? std::string("whole disk read back")
                                          : std::to_string(v.samples) + " samples (" +
                                                pm::coverage_percent(v.bytes_checked, v.target_bytes) + " of the disk)") +
                                  ", " + std::to_string(v.mismatches) + " mismatches"));
            }
            el.push_back(separator());
            const bool retry = cert_ && !saved;
            if (!cert_) {
                el.push_back(text("Certificate NOT created: " + cert_error_) | color(Color::RedLight));
            } else if (saved) {
                el.push_back(text("Certificate   " + cert_save_.path));
                el.push_back(text("Signed with   " + key_note_) | dim);
            } else {
                el.push_back(paragraph("Certificate NOT saved to " + opts_.out_dir + ": " + cert_save_.error) |
                             color(Color::RedLight));
                el.push_back(paragraph(cert_save_.path.empty()
                                           ? "Kept         in this app only. Don't quit or power off."
                                           : "Kept         " + cert_save_.path + " (in RAM until power-off)") |
                             color(Color::Yellow));
                el.push_back(text("Signed with   " + key_note_) | dim);
                el.push_back(paragraph(opts_.kiosk && !cert_save_.path.empty()
                                           ? "Plug in a USB stick labelled PM-CERTS with free space and press q. The "
                                             "certificate is copied to it when PurgeMark starts again."
                                           : "Make room or fix the folder, then press s to try again."));
            }
            return vbox({header("Result"), window(text(" Summary "), vbox(std::move(el))), filler(),
                         footer(retry ? "s try saving again   Enter back to drive list   q quit"
                                      : "Enter back to drive list   q quit")}) |
                   flex;
        });
        return CatchEvent(view, [this](Event e) {
            if (e == Event::Character('s')) {
                std::lock_guard lock(result_mu_);
                if (cert_ && !cert_save_.saved()) pm::retry_save(cert_save_, *cert_, opts_.out_dir);
                return true;
            }
            if (e == Event::Return) {
                refresh();
                page_ = kList;
                return true;
            }
            if (e == Event::Character('q')) {
                screen_->Exit();
                return true;
            }
            return false;
        });
    }

    static Element header(const std::string& title) {
        return hbox({text(" PurgeMark ") | bold | inverted, text("  " + title) | bold, filler(),
                     text("verifiable drive sanitization ") | dim});
    }
    static Element footer(const std::string& keys) { return text(" " + keys) | dim; }
};

}  // namespace

int main(int argc, char** argv) {
    Options opts;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--out" && i + 1 < argc) opts.out_dir = argv[++i];
        else if (a == "--key" && i + 1 < argc) opts.key_path = argv[++i];
        else if (a == "--include-loop") opts.include_loop = true;
        else if (a == "--experimental") opts.experimental = true;
        else if (a == "--kiosk") opts.kiosk = true;
        else if (a == "--ascii") opts.ascii = true;
        else {
            std::cerr << "usage: purgemark [--out DIR] [--key PRIVATE.pem] [--include-loop] [--experimental]\n"
                         "                 [--kiosk] [--ascii]\n";
            return 2;
        }
    }
    if (::geteuid() != 0) {
        std::cerr << "purgemark needs root to query and erase drives.\n";
        return 1;
    }

    const char* term = std::getenv("TERM");
    g_ascii = opts.ascii || (term && std::string_view(term) == "linux");
    g = g_ascii ? &kAscii : &kUnicode;

    App app(opts);
    const int rc = app.run();
    if (app.power_off_requested()) {
        ::execl("/usr/bin/systemctl", "systemctl", "poweroff", static_cast<char*>(nullptr));
        std::perror("systemctl poweroff");
        return 1;
    }
    return rc;
}
