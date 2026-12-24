# Design notes

These are the decisions that weren't obvious to me when I started, and why each one went the way it did.

## Use the drive's own erase where possible

On an SSD, overwriting from the host can't reach everything. The drive keeps spare flash for wear levelling and bad blocks, and a write to LBA 0 lands wherever the controller decides. Modern SSDs already encrypt everything they store with an internal key, so the fast and thorough way to erase one is to have the drive throw that key away (a crypto erase) or erase its flash blocks itself. That's what NVMe Sanitize, NVMe Format with SES=2, and ATA SANITIZE are for.

So the order of preference is:

| Drive | First choice | Fallback |
|---|---|---|
| NVMe | Sanitize (crypto or block erase), Format SES=2 | Format SES=1, overwrite |
| SATA | SANITIZE (crypto scramble or block erase) | overwrite |
| USB stick, SD card, virtual disk | none | overwrite |

That's the order the methods are listed in. The sanitize commands are still experimental, so they only run when someone picks them. Left to itself, PurgeMark uses Format on an NVMe drive that supports it and an overwrite on everything else.

Overwrite stays as the fallback because it works on anything, and on a hard disk without remapped sectors it's perfectly good.

## NIST levels are claimed conservatively

NIST SP 800-88 has three levels: Clear (protects against ordinary recovery tools), Purge (protects against lab-grade recovery), and Destroy (physical destruction). Whether a command reaches Purge sometimes depends on how the vendor implemented it. ATA Security Erase on SSDs and NVMe Format SES=1 are the usual examples. In those cases PurgeMark claims Clear. The mapping lives in one function, `nominal_level()` in `core/src/methods.cpp`, which the UI and the certificate both use. A drive counts as an SSD if either the kernel or the drive itself says so. USB bridges often report SSDs as spinning disks, and some SSDs leave the rotation field in IDENTIFY empty. Taking an HDD for an SSD only lowers the claim to Clear, while the other mistake would overclaim.

## Verification has two modes

After an overwrite the expected bytes are known, so the check is direct: read about 1000 random 64 KiB samples and compare them with what was written. The random pattern is an AES-256-CTR keystream, so the expected bytes can be regenerated at any offset without storing anything. Reads use `O_DIRECT`, so the page cache can't hand back what we just wrote.

After a firmware erase the drive decides what's left (zeros, ones, or ciphertext under a key that no longer exists), so there's nothing to compare against. Comparing against the old contents doesn't work well either, because a brand-new drive is mostly zeros before and after. So before sending the command, PurgeMark writes random canaries into every region it's going to sample, and afterwards none of them may survive. This also catches a drive that reports success without doing anything.

The sample positions come from a seed that's recorded in the certificate, and the first and last regions are always included, because that's where partition tables live.

A sample catches an erase that failed or stopped part way, but it can miss a small patch that was skipped. So after an overwrite there's also the option of reading the whole disk back (`--full-verify`, or a checkbox in the GTK and terminal apps). It takes about as long as the overwrite did. The certificate records which of the two ran and how much of the disk was read. Firmware erases always stay sampled, since there's no known content to compare a full read against.

## Safety checks before anything is written

A disk is refused if it's:

- read-only
- mounted, including the live USB the ISO booted from
- used as active swap
- held by device-mapper, md RAID, LVM or LUKS
- held by anything else in the kernel or by another program, such as a ZFS pool or a btrfs that spans several disks

The last one needs root. ZFS and btrfs don't list all their disks in the mount table or sysfs, so PurgeMark opens each disk that looks free with `O_EXCL`, read-only, and closes it again. The kernel refuses that if the disk or one of its partitions is taken.

NVMe Sanitize always acts on the whole controller, and Format does too when the controller's FNA field says so. For those methods the same checks run on every other namespace of the controller, and the method is refused if any of them is in use. Overwrite and per-namespace Format only need the chosen namespace to be free. The check runs once when drives are listed and again right before the erase starts. An idle namespace doesn't block anything, but it can still hold data, so before you confirm, the apps and the CLI warn that the erase covers all the namespaces on the drive and how many there are. If the drive doesn't list its namespaces, they warn anyway.

SATA drives can also hide part of themselves. A Host Protected Area (or its newer form, Accessible Max Address) and a Device Configuration Overlay both make the drive report a smaller size than it really has, and the kernel's idea of the disk size comes from that report, so an overwrite never touches the hidden part. Old data can sit there, and so can anything someone deliberately tucked away. When it probes a drive, PurgeMark asks for the native maximum address and, where DCO is supported, the factory maximum, and compares them with the visible size. If anything is hidden, every method is refused, firmware ones included, because whether SANITIZE covers a hidden area is up to the vendor. `pmark probe` prints the numbers. To go ahead, unhide it first: `hdparm -N <native max LBA + 1> /dev/sdX` lifts an HPA until the next power cycle (prefix the number with `p` to make it permanent), followed by `echo 1 > /sys/block/sdX/device/rescan` so the kernel sees the new size. A DCO needs `hdparm --dco-restore`, which resets the drive's feature configuration too. Some drives and USB bridges don't answer these queries. Either number is enough to rule out an HPA, because an HPA can't reach past the factory maximum. Only the factory maximum can rule out a DCO, because a DCO lowers the native maximum as well. If the drive supports an HPA and neither number can be read, or supports DCO and the factory maximum can't be read, the erase is still allowed, but `probe`, the erase screens and the certificate all say that the check was incomplete. `pmark probe` shows a missing factory maximum as `DCO max LBA not reported`.

The operator also has to type the drive's serial number. Device names get reused, so a drive that's swapped after the scan can leave a different one behind the same `/dev/sda`. Once the disk is open for writing, and before anything is written, PurgeMark checks that it's still the one that was confirmed. It compares the kernel's disk sequence number, which is new every time a disk is attached. Kernels before 5.15 don't have it, so there the size, model and serial are read again and compared. On those kernels, two drives that report the same of all three can't be told apart.

The live system boots with `noswap`, doesn't auto-mount anything, and has udisks, LVM, mdadm and smartd masked, so the disks it's about to erase stay untouched.

## Failures stay contained

The sanitize commands are labelled experimental until they've been tested on more real drives. `auto` and the UI's default only ever pick tested methods. If a sanitize fails, PurgeMark sends the command that lets the drive leave its "sanitize failed" state (AUSE on NVMe, FAILURE MODE plus CLEAR on ATA), so a failure doesn't leave the drive refusing all access. Status polling gives up after five consecutive errors or 24 hours. Every erase runs inside a catch-all that turns an unexpected exception into a failed certificate instead of a crashed kiosk.

The certificate may be the only record of an erase that took hours, so it isn't thrown away when it can't be saved. If the `PM-CERTS` stick is full, read-only or was pulled out, the apps put the certificate in `/run/purgemark/unsaved` (RAM) and say so on the result screen, next to a button to try again. A half-written file is deleted rather than left looking like a certificate that fails to verify. When the kiosk starts, which "Look for the stick again" makes it do, it mounts whichever `PM-CERTS` stick is plugged in and moves those certificates onto it. The CLI prints the certificate to the terminal instead.

ATA SANITIZE stays off for drives in a USB enclosure, even with `--experimental`. A lot of USB-to-SATA bridges drop the command, time out while the drive is still busy, or reset half way, and the drive can end up stuck in the sanitize-failed state with nothing on the other side able to clear it. The UI lists the method but greys it out. From the command line it needs both `--method ata-sanitize-...` and `--allow-usb-sanitize`, and `auto` never picks it.

## Talking to drives directly

There's no dependency on nvme-cli, hdparm or sg3_utils. NVMe commands go through `NVME_IOCTL_ADMIN_CMD`. ATA commands go through `SG_IO` as ATA PASS-THROUGH(16), with both descriptor-format and fixed-format sense data parsed for the returned registers. The byte-level encoding and parsing are pure functions with unit tests (`tests/test_identify.cpp`), separate from the ioctl calls.
