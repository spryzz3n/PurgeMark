# Testing

## Unit tests

`ctest` runs five suites, none of which need root or real disks:

- **device**: builds a fake sysfs tree (NVMe, SATA, USB, a disk held by LVM, a loop device, an empty card reader, an NVMe multipath path node) and checks discovery and the safety checks against it.
- **identify**: parses synthetic NVMe and ATA identify data, checks method ranking, and checks the exact bytes of every ATA PASS-THROUGH command and the parsing of both sense-data formats.
- **crypto**: canonical JSON (including the RFC 8785 key-order example), Ed25519 signing and tamper detection, key files, and the offset-addressable keystream.
- **erase**: overwrite, both verification modes and cancellation, run against image files.
- **android**: the station's checks on phone records. Most cases build their certificate chains in code, including forged ones. Four chains from real keystores, taken from Google's attestation samples, check that genuine chains get through path validation and are matched against Google's published roots. They're in `tests/data/android`.

`ctest` also runs `tests/cli_invalid_text.sh`, which runs `pmark erase` on image files with operator, organization and file names that aren't valid UTF-8. It also runs `tests/cli_verify_cert.sh`, which checks the exit status of `pmark verify-cert` with and without a trusted key, and how it copes with certificates whose contents are odd: a field of the wrong type, or control characters that try to fake the trust line. `tests/sign_test_cert.cpp` signs those. `tests/cli_samples.sh` checks that `--samples` refuses anything but a whole number from 1 to 1,000,000 before writing.

`node verifier/test.js` checks that a certificate signed by the C++ tool verifies in the JavaScript verifier.

## Sanitizers and fuzzing

CI builds the tests a second time with AddressSanitizer and UndefinedBehaviorSanitizer and runs them again. Locally:

```sh
cmake -S . -B build-san -DCMAKE_CXX_COMPILER=clang++ -DPM_SANITIZE=ON
cmake --build build-san && ctest --test-dir build-san
```

It also runs a libFuzzer target for a minute on each parser that reads outside input:

- **certificate**: `parse_strict` and `verify_certificate` on any bytes, seeded with a real certificate.
- **android_record**: a phone record as `pmark android verify` reads it.
- **attestation_der**: one DER certificate as the leaf of an otherwise fixed record. This reaches the X.509 parsing and the hand-written reader for the attestation extension, seeded with the certificates in `tests/data/android`.
- **identify**: ATA and NVMe identify data, ATA sense data and the NVMe sanitize log.
- **text**: the UTF-8 and control-character escaping, base64, the QR challenge and method names. It also checks that escaped text is always valid UTF-8 without control characters, and that base64 decodes back to the same bytes.

```sh
cmake -S . -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DPM_BUILD_FUZZERS=ON
cmake --build build-fuzz && fuzz/run.sh build-fuzz 60
```

A crash leaves the input that caused it in `build-fuzz` as `crash-*`. Running the fuzzer on that one file, `build-fuzz/fuzz_certificate crash-...`, reproduces it.

## On real block devices

`tests/integration/erase_test_disks.sh` is destructive and finds its disks by serial number, so it can't hit the wrong one. It plants secret strings across each disk and erases with the default method. It then checks the whole disk for leftovers, streaming it, since a fully zeroed disk has no newlines and naive `grep` runs out of memory. It also checks that a mounted disk and a wrong confirmation are both refused, and that the certificates verify.

I ran it on a Debian 13 VM on Proxmox with an emulated NVMe drive and two SATA disks. QEMU emulates NVMe Format but not Sanitize, and its SATA disks support neither SANITIZE nor the security feature set. So in practice that run covered overwrite on SATA and Format SES=1 on NVMe. On the NVMe disk an independent full read afterwards found zero non-zero bytes.

```
args: -drive file=/dev/pve/vm-NNN-disk-nvme,if=none,id=nvme0,format=raw \
      -device nvme,drive=nvme0,serial=PMNVME0001
```

## The ISO

The ISO was booted in a separate VM with no network, under both OVMF (UEFI) and SeaBIOS, with an NVMe disk, a SATA disk and a small USB stick labelled `PM-CERTS`. Screenshots came from the QEMU monitor (`screendump`), and keystrokes were sent with `qm sendkey`.

That first boot found several real problems, all fixed:

- the boot menus waited forever
- there was no D-Bus, so logind didn't run, nothing spawned on tty2 and the power button was ignored
- the console font couldn't draw the radio-button symbols, so the selected erase method was unreadable
- live-config's own autologin for a non-existent user broke the tty2 shell

After the fixes it boots unattended in both modes. It erases a disk, writes the certificate to the USB stick, and powers off cleanly from `p p` or the power button. The certificate still verified after the stick was read back on another machine.

## On a real SSD

The 0.4.0 ISO was booted on a desktop PC with a Samsung SSD 980 500GB. Three erases were run on it one after another from the tty2 shell: NVMe Format with SES=2, NVMe Sanitize crypto erase, and NVMe Sanitize block erase. The drive reported each one complete. The canaries planted beforehand were gone from all 1002 sampled regions each time, and `pmark verify-cert` accepted all three certificates. There was no independent full read of the drive afterwards.

The same session turned up two problems on a hard drive in a USB enclosure. The ISO was running `smartd`, which upset the enclosure at boot, and nothing warned when a hidden area couldn't be ruled out. Both are fixed after 0.4.0.

## On a faulty hard drive

The 0.4.0 ISO also overwrote a 1 TB hard drive, already known to be damaged, in a USB enclosure with a JMicron bridge. All 931.5 GiB were written at an average of 132.7 MB/s, and no write returned an error. The read-back then found 10 of 1002 samples that didn't match, the first about 214.5 GB in, so PurgeMark reported `FAILED` and signed a certificate with the result `failed`.

A plain `dd` read of the same area afterwards stalled, then the drive dropped off the USB bus by itself and came back. That points to the hardware, but not to which part: it could be the disk, the enclosure or the cable. The random pattern was also compared, in write-sized and sample-sized pieces, at offsets across a 1 TB range, with no differences.

So this run shows verification catching a bad erase that the drive had reported as fine. It isn't a passing overwrite, and the drive doesn't count as erased.

## On a real phone

The Android flow was run once on a Redmi Note 7S (Android 10, MIUI 12.5, full-disk encryption, TEE key). MIUI refuses `adb install`, so the APK was copied to the phone and installed from the file manager. `pmark android begin` made the challenge, the record came off the phone with `adb pull`, and `pmark android verify` with Google's current roots gave `PASSED`. The app's reset then ran without MIUI stepping in, and the phone came back at its setup screen.

## Not tested yet

An overwrite hasn't passed on a real drive yet. The only one tried was the faulty disk above.

ATA SANITIZE and NVMe Sanitize's overwrite action haven't run against real hardware. The hidden-area check hasn't met a real HPA or DCO either: that needs a drive on a SATA port, because the USB enclosure I tried doesn't pass the commands through properly.
