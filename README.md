<!-- Copyright 2026 Alex Garcia
     SPDX-License-Identifier: Apache-2.0 -->
# PitayaSecrets

PitayaSecrets is a macOS kernel extension for boards that Apple does not make, such as the Raspberry Pi 5. On such a board, the keys of macOS's accounts are in the hands of Apple's key store for virtual Macs (`AppleVPKeyStore`, with `AppleVirtualPlatform`). That key store asks the machine for two things that the board does not have:

- a store for a few small records, which survive a restart
- AES with a key that is built into the machine

PitayaSecrets offers both in software. It takes the place of Apple's `AppleVirtIOStorage`, and has its bundle id, because Apple's extensions link to that.

## Security

- **What PitayaSecrets keeps is not protected.** The machine's key and the records lie in two files on the drive, `.PiSecrets.0` and `.PiSecrets.1` in `/System/Volumes/xarts`. Whoever has the drive can read them and replace them, and so can root on the running macOS.
- **Do not give away a copy of a drive on which macOS is set up.** An image or a clone has the two files too, and they open the accounts on it.
- **Do not rely on FileVault with it.** On a Mac the Secure Enclave holds the key and limits how often a password can be guessed. Here the key is on the same drive as the data, and whoever has the drive can guess the password without limit.
- **Do not delete the two files, and do not put older copies of them back.** What macOS has sealed with the key cannot be opened without it, and Apple's key store finds out if the records are older than the drive: macOS may then not start. A backup of the two files is good only together with one of the whole drive.

## What you need

- a Raspberry Pi 5 that starts macOS, with [XNU for the Raspberry Pi 5](https://github.com/pitayaOS/xnu) and a loader such as [planckBoot](https://github.com/pitayaOS/planckBoot). PitayaSecrets uses Apple's interfaces as they are in macOS 26.5, 26.7.5 and 27.3.1
- the volume xART on its drive, which macOS mounts at `/System/Volumes/xarts`
- to build: a Mac with Xcode or the Command Line Tools (`xcode-select --install`)

Nothing of Apple's is in this repository.

## Building

```sh
Tools/build.sh
```

| Result | For |
|---|---|
| `build/PitayaSecrets.kext` | a kernel collection with Apple's `IONVMeFamily`, as a Pi with an NVMe drive needs it |
| `build/without-nvme/PitayaSecrets.kext` | a kernel collection without it |

`Tools/build.sh test` runs the tests on the Mac. They need no Raspberry Pi.

`PitayaSecrets.xcodeproj` is for Xcode 27. The scheme PitayaSecrets builds the first of the two, into Xcode's own folder for products (Product > Show Build Folder in Finder). The scheme PitayaSecretsTests runs the tests.

## Using it

Put `PitayaSecrets.kext` into the kernel collection together with Apple's `AppleVirtualPlatform`, `AppleVPKeyStore` and `AppleVPCredentialManager`. `kmutil` must not find Apple's `AppleVirtIOStorage.kext`: give it a folder with Apple's extensions that does not have this one.

The files of all these extensions must belong to root, or `kmutil` leaves them out, often without a message. Put a copy of `PitayaSecrets.kext` into a copy of the folder with Apple's extensions, and look at the finished collection:

```sh
sudo cp -R build/PitayaSecrets.kext <folder>
sudo chown -R root:wheel <folder>
kmutil inspect -B <collection>
```

The last command must show `com.apple.iokit.AppleVirtIOStorage` with the version 1.0.3 and the path of `PitayaSecrets.kext`.

Do not load PitayaSecrets on a Mac.

The log says what became of the files, for an administrator without `sudo`:

```sh
/usr/bin/log show --last boot --predicate 'sender == "PitayaSecrets"' --style compact
```

If macOS does not come up at all, only the serial port has these lines.

| Line | Meaning |
|---|---|
| `PitayaSecrets: read, generation …` | the key and the records are there. If a number after `files` is neither 0 nor 2, that file could not be used, and the last change may be missing |
| `PitayaSecrets: made new, generation …` | there were no files, or only empty ones; there is a new key |
| `PitayaSecrets: ONE FILE ONLY, changes are lost at the next start, cannot read …` | the file that the line names cannot be read. The key and the records come from the other one, so the last change may be missing. Neither file is written to: change no password and add no account now, and restart. If the line names the same file at every start, rename that one, never the other: `sudo mv <file> <file>.old`. After a restart the good file is used as usual, and the next change makes a new second one |
| `PitayaSecrets: the machine goes down, and the volume was not there` | nothing to do: the machine was switched off or restarted before the volume came. The second stage of Apple's installer always ends like this, as it has no such volume. The line `IN MEMORY ONLY` behind it belongs to it |
| `PitayaSecrets: IN MEMORY ONLY, lost at the next start, …` | there is a key for this start only. Change no password and add no account now, and restart. If a number after `files` is 6, the volume did not come within 300 seconds or cannot be written to, and the files are not the reason: leave them as they are. If both are 2 or 1003, there is no key in the files yet, and the first one could not be written. Otherwise files are there and none can be used: PitayaSecrets does not write over them, and the next start tries again. Only if this has been so at every start since PitayaSecrets was first used on this drive, nothing was ever kept: then rename the files that are there, `sudo mv <file> <file>.old`, and the next start makes new ones |
| `PitayaSecrets: … NOT KEPT` | a change could not be written, and may be missing after the next start. Change no password and add no account until a later line says `good`, and leave the two files as they are |

## Licence

Apache-2.0, see [LICENSE](LICENSE), [NOTICE](NOTICE) and [CREDITS.md](CREDITS.md). PitayaSecrets is not affiliated with or endorsed by Apple Inc. or Raspberry Pi Ltd. macOS and Mac are trademarks of Apple Inc. Raspberry Pi is a trademark of Raspberry Pi Ltd.
