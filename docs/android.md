# Android

The Android app resets a phone and leaves behind a signed record of what the phone was and how its storage was protected just before the reset. A computer running `pmark` (the station) hands the phone a one-time challenge and checks the record afterwards.

This is at an early stage. The whole flow has been tried once on a real phone: a Redmi Note 7S on Android 10 (MIUI 12.5, full-disk encryption, TEE key, no StrongBox). Its record passed `verify` with Google's roots, and the app's own reset worked and brought the phone back to its setup screen. Other phones, file-based encryption and StrongBox keys haven't been tried yet. `verify` also leaves out some checks, listed under [what's missing](#whats-missing), so treat a `PASSED` as strong evidence rather than proof.

## Why a factory reset

An app can't reach the raw flash, so overwriting isn't an option. Phones from Android 10 on are required to encrypt user data, and a factory reset throws away the keys, which leaves the old data unreadable. The app needs Android 10 or later, and won't continue if the phone reports that its storage isn't encrypted.

## Installing

Download `purgemark-android-0.4.2.apk` from the [0.4.2 release](https://github.com/spryzz3n/PurgeMark/releases/tag/v0.4.2), copy it to the phone and open it in the file manager. Android asks you to allow installs from that app first. On Xiaomi phones `adb install` is blocked unless you sign in to a Mi account, so the file manager is the easier route there.

Every release is signed with the same key. To check a download, run `apksigner verify --print-certs` on it; the certificate's SHA-256 should be:

```
daf56b61ace02271087865a4151a8415c64f42576342f4aeb88d7c7b843ffc56
```

Updates only install over an app signed with that same key, so the debug builds you make yourself have to be uninstalled first.

## Using it

1. On the station, make a challenge:

   ```sh
   pmark android begin --out challenge.txt
   ```

   This saves 32 random bytes to the file and shows them as a QR code. The QR code needs `qrencode`. Make a new challenge for every phone.

2. In the app, look over the phone's details, then scan the code. The app creates a key in the phone's keystore with the challenge built into its attestation, and signs the record with it. It tries StrongBox first, then the TEE.

3. Get the record off the phone, because the reset deletes it. Either save it to a USB stick or SD card from the app, or copy it over USB with the `adb pull` command the app shows. That needs USB debugging on the phone and `adb` on the computer, and the live ISO doesn't include `adb`.

4. Check the record before erasing anything. You need Google's attestation root certificates, which are published as a JSON list:

   ```sh
   curl -s https://android.googleapis.com/attestation/root | jq -r '.[]' > roots.pem
   pmark android verify purgemark-record-*.json --challenge challenge.txt --roots roots.pem
   ```

5. Back in the app, allow it to reset the phone, tick the box saying the record is saved, and type `ERASE`. If Android refuses the reset, the app points you to the one in Settings.

Without a station, the app can make up its own challenge. The record says so (`"source": "self"`), and it can't pass `verify`, because there is no station challenge to compare it with.

The app has no internet permission. It uses the camera for the QR code, and device admin rights for the reset.

## The record

A JSON file with the schema `purgemark.android-record/v1`:

| Field | Contents |
|---|---|
| `record_id`, `created_at` | a random ID, and the time on the phone's clock |
| `challenge` | the challenge, and whether it came from a station or the phone itself |
| `device` | manufacturer, model, Android version, security patch, build fingerprint |
| `posture` | storage encryption, screen lock, StrongBox, USB debugging |
| `intended_method` | `factory-reset-crypto-erase` when storage is encrypted |
| `key` | the key's security level and its attestation certificates |
| `signature` | ECDSA P-256 with SHA-256 over the RFC 8785 canonical form of everything else |

There's no serial number or IMEI, because Android 10 and later don't let ordinary apps read them.

## What `verify` checks

| Line | Meaning |
|---|---|
| `signature` | the record was signed by the key in the first certificate and hasn't changed since |
| `chain` | the certificates form a valid path from the key up to a self-signed root: each one is signed by the next, and each signer is a CA allowed to sign certificates |
| `attested level` | where the attestation says the key lives: `strongbox`, `tee` or `software` |
| `challenge bound` | the challenge in the record is the one in the attestation |
| `station challenge` | it's also the one in your challenge file |
| `trusted root` | the last certificate's key is in your roots file |

The result is `PASSED` (exit code 0) only if all of these hold, the key isn't a software one, and the record agrees with the attestation about the level. Leaving out `--challenge` or `--roots` gives `NOT PROVEN`.

## What a record doesn't prove

- **That the phone was reset.** The record is made before the reset and only states the intention. Someone still has to see the phone come back up at its setup screen.
- **That the details are true.** The model, encryption state and time are what the app reported. `verify` doesn't compare them with the attestation.
- **Which phone it was.** With no serial number in the record, matching it to a particular phone is up to the operator.

## What's missing

`verify` doesn't do all the checks an attestation needs:

- It doesn't check Google's list of revoked attestation keys. It also ignores certificate dates on purpose: attestation certificates are short-lived and phone clocks can be wrong, and a record should still check out later.
- It doesn't check that the key was made by the PurgeMark app, or that the phone was running verified, locked software.

There's also no step yet that turns a record into a PurgeMark certificate, so `pmark verify-cert` and the browser verifier don't accept these files.
