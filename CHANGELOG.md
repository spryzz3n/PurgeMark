# Changelog

Releases are on the [releases page](https://github.com/spryzz3n/PurgeMark/releases). Versions before 1.0 are previews and the certificate format may still change.

## 0.4.0 (not released yet)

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
