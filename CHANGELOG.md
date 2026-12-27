# Changelog

Releases are on the [releases page](https://github.com/spryzz3n/PurgeMark/releases). Versions before 1.0 are previews and the certificate format may still change.

## 0.4.2 (2026-12-27)

- In the terminal UI, Ctrl+C during an erase closed the screen and left a blank terminal until the erase ended, possibly hours later, with no result shown ([#35](https://github.com/spryzz3n/PurgeMark/issues/35)). An overwrite kept going, and a second Ctrl+C killed the program and lost the certificate. Now Ctrl+C stops an overwrite as Esc does; for a firmware erase it says the erase can't be stopped and waits. Either way the result and the certificate's path are printed, and a second Ctrl+C is ignored.
- Android: turning the phone no longer sends the app back to the first step and drops the record ([#31](https://github.com/spryzz3n/PurgeMark/issues/31)). A save the storage app didn't open is now reported as failed instead of counted as saved, and saving over an existing file no longer leaves the end of the old one behind. On Android 10 and 11 a StrongBox key was recorded as `tee`, so `pmark android verify` failed on exactly the phones with the strongest key storage; it's now recorded as `strongbox`.
- The graphical app, terminal UI and CLI refuse to erase if the drive was swapped after it was scanned ([#9](https://github.com/spryzz3n/PurgeMark/issues/9)). Before this, a new drive that took over the old one's name could be erased.
- A certificate that can't be saved, because the `PM-CERTS` stick is full or was pulled out, is no longer lost ([#11](https://github.com/spryzz3n/PurgeMark/issues/11)). The apps keep it in RAM, show the erase as done with the certificate not saved, and offer to try again. The kiosk moves kept certificates to the stick when it next starts, and picks up a stick that was unplugged and plugged back in. A failed save no longer leaves a cut-off file.
- Before you confirm an NVMe erase that covers every namespace on the drive, the apps and the CLI now say so ([#13](https://github.com/spryzz3n/PurgeMark/issues/13)). The drive details and `pmark probe` also say it for Sanitize overwrite and Format user data erase, where it was missing.
- Disks used by ZFS, by a btrfs that spans several disks, or by another program no longer show as free ([#15](https://github.com/spryzz3n/PurgeMark/issues/15)). Before this, an NVMe erase that covers every namespace could be started while another namespace on the drive was used that way. `pmark list` needs root to detect them, and says so if it isn't run as root.
- An SSD in a USB case, which the bridge reports as a spinning disk, no longer gets a certificate that says `hdd` and claims Purge for ATA Security Erase ([#18](https://github.com/spryzz3n/PurgeMark/issues/18)). The method list said Clear. A drive now counts as an SSD if either the kernel or the drive says so, and the list, the confirm screens and the certificate all use that. A SATA SSD that doesn't report its rotation rate is no longer listed as Purge.
- A finished erase no longer ends without a certificate because of text that isn't valid UTF-8 ([#17](https://github.com/spryzz3n/PurgeMark/issues/17)). `pmark erase` and the terminal UI refuse such an operator name (and `--org`) before anything is written. Bad bytes in what the drive reports are written as `\xFF`, on screen and in the certificate. Those in an image file name or an error message are written that way in the certificate. A drive with such a byte in its serial can now be confirmed in the graphical app.
- During a firmware erase (NVMe Sanitize or Format, ATA SANITIZE), the graphical app and the terminal UI no longer offer Cancel and then show "Cancelling..." while the erase carries on ([#21](https://github.com/spryzz3n/PurgeMark/issues/21)). Such an erase can't be stopped once the drive has the command, so they now say that and ask you to keep the machine on. Ctrl+C in `pmark erase` says the same instead of being silently ignored.
- A drive that supports DCO now gets the "hidden-area check incomplete" warning when its factory size can't be read ([#23](https://github.com/spryzz3n/PurgeMark/issues/23)). Before this, a drive that supported DCO but not HPA, or whose native size could be read but not its factory size, counted as checked, although a DCO could be hiding sectors.
- `pmark verify-cert` now exits with 1 unless `--trusted-key` is given and matches the signer ([#25](https://github.com/spryzz3n/PurgeMark/issues/25)). Before this it exited with 0 for any valid signature, including a self-attested certificate that anyone could have made. Scripts that call it without `--trusted-key` need that flag, or `--allow-untrusted` to accept any signer as before.
- `pmark verify-cert` no longer crashes on a certificate with a field of the wrong type, and no longer prints control characters from a certificate ([#27](https://github.com/spryzz3n/PurgeMark/issues/27)). A newline or terminal escape codes in a field could show a fake "signer matches the trusted key" line, or hide the real "NOT TRUSTED" one. Such a certificate is now reported as malformed, and control characters are shown as `\x1B` and the like. Text that drives report (model, serial, firmware) is escaped the same way before it reaches the screens.
- `pmark erase --samples` only takes a whole number from 1 to 1,000,000 ([#29](https://github.com/spryzz3n/PurgeMark/issues/29)). Before this, `0` read just the first and last region and still passed, `12abc` was read as 12, values past 2^32 wrapped around, and `-1` ran out of memory after the overwrite, so a wiped drive got a certificate saying the erase failed. With `--full-verify`, the read-back speed and time left are now measured from when the read-back starts.
- The terminal UI ignored every key on the progress and result screens: Esc didn't cancel an overwrite, and Enter and `q` didn't leave the result.
- `iso/build.sh` no longer builds the unit tests: it passed the old `ZT_BUILD_TESTS` option name, which CMake ignored ([#32](https://github.com/spryzz3n/PurgeMark/issues/32)). The `.sha256` file next to the ISO now holds just the file name, so `sha256sum -c` works after both are downloaded, instead of failing on the build machine's path.
- CI also runs the tests with AddressSanitizer and UndefinedBehaviorSanitizer, and fuzzes every parser that reads outside input (certificates, phone records and their attestation certificates, drive identify data, and the text and base64 helpers). See [testing.md](docs/testing.md#sanitizers-and-fuzzing). The sanitizers found a test that read from a freed list, which is fixed.

## 0.4.1 (2026-12-16)

Known issues, to be fixed in 0.4.2:

- If a drive is swapped after the scan and the new one gets the same device name, PurgeMark can erase the new drive. Rescan right before every erase, and don't swap drives while the app is open or the CLI is waiting for confirmation.
- If the `PM-CERTS` stick is full or unplugged, the apps can lose the certificate and show a good erase as failed. Plug in a stick with free space before booting and leave it in until the certificate is saved.
- Some NVMe erases cover every namespace on the drive, and the confirm screen doesn't say so. Namespaces used by ZFS or a multi-device btrfs may not be detected as in use, so don't erase a drive that has one.
- `pmark verify-cert` reports success without `--trusted-key` even though it can't tell who signed the certificate. Always pass `--trusted-key` in scripts.

Erasing:

- NVMe Format (crypto erase) and NVMe Sanitize (crypto and block erase) passed on a real SSD, a Samsung 980. Sanitize stays experimental until it has run on more drives.
- PurgeMark warns, on screen and in the certificate (`device.hidden_area_check`), when a drive supports an HPA and its real size can't be read.
- Firmware erases no longer show a made-up speed.
- An overwrite of a faulty 1 TB USB hard drive failed verification, and the certificate says `failed`. An overwrite hasn't passed on a real drive yet, only on virtual disks and images.

Live ISO:

- `smartd` no longer runs, so nothing scans the drives at boot. It could hang USB enclosures.

Android:

- The app is now published as a signed APK, `purgemark-android-0.4.1.apk`.
- The app has its own icon, with a single-colour version for themed icons.
- Tested end to end on a real phone (Redmi Note 7S, Android 10): the record passed `verify` and the app's reset worked.
- The station's record checks are also tested against real attestation chains from Google's samples.

## 0.4.0 (2026-12-12)

Erasing and verifying:

- After an overwrite you can now read the whole disk back instead of a sample: `pmark erase --full-verify`, or the option in the GTK and terminal apps. It takes about as long as the overwrite.
- Certificates now record `verification.scope` (`sampled` or `full`) and `verification.coverage`. Certificates from earlier versions don't have these fields.
- SATA drives that hide part of their capacity behind an HPA or DCO are refused, and `pmark probe` prints the sizes it compared. So far this is covered by unit tests only.
- ATA SANITIZE stays off for drives behind a USB bridge, even with `--experimental`. It needs `--allow-usb-sanitize` as well.

Verifiers:

- Both the command-line and browser verifiers reject certificates that contain decimal numbers or duplicate keys.

Android:

- Signed pre-wipe record with keystore attestation, followed by a factory reset.
- The app's screens, built with Compose.
- Station pairing: `pmark android begin` shows a one-time challenge as a QR code and `pmark android verify` checks the record the phone sends back. The ISO now includes `qrencode`.
- Tested in the emulator only, not on a real phone yet.

Other:

- CI builds the GTK app and the Android app, alongside the core, CLI and terminal UI.
- The docs explain what a certificate signature does and doesn't prove.

## 0.3.0 (2026-11-10)

- NVMe Sanitize, and Format when the controller applies it to every namespace, are refused while another namespace on the same controller is in use.

## 0.2.0 (2026-11-09)

- Renamed from ZeroTrace to PurgeMark. Certificates use the new `purgemark.certificate/v1` schema, so 0.1.0 certificates don't verify with newer versions.
- The live ISO boots into a GTK4 app running under Cage. The terminal UI is still there as a fallback.
- Project site at [purgemark.skysec.org](https://purgemark.skysec.org), with the browser verifier.
- First pieces of the Android app.

## 0.1.0 (2026-10-30)

First preview, rewritten from scratch after the SIH 2025 version.

- Disk discovery and safety checks for mounted disks, swap and LVM/RAID/LUKS holders.
- Software overwrite, NVMe Format and Sanitize, and ATA SANITIZE, each followed by a read-back check.
- Ed25519-signed certificates over RFC 8785 canonical JSON, with command-line and browser verifiers.
- Terminal UI and a live ISO for UEFI and legacy BIOS.
