# ZX Spectrum and ZX Spectrum Next

The Sinclair ZX Spectrum 48K / 128K and the ZX Spectrum Next for TRX64U MultiCore on the C64 Ultimate and the Ultimate 64 Elite II (XC7A50T or XC7A100T).

| Core | Folder | Version |
|---|---|---|
| ZX Spectrum 48K / 128K | `cores/zx/` | 0.8.0 |
| ZX Spectrum Next | `cores/zxnext/` | 0.8.0 |

Each core is a large core: its own bitstream, its own `.cor`, its own app. State in the registry: experimental.

- ZX Spectrum: 48K and 128K, tapes and snapshots.
- ZX Spectrum Next: runs from the user's SD image, or from a folder (below).

## New in 0.8.0

- **Apps on F6**: the core's menu has the page `Apps` as soon as an application with a page of its own is installed, for example the terminal (`terminal.u2a`). You add one in the File Browser of the host with **A** (MultiCore 0.4.1).
- **A USB stick comes back** after a failed transfer. Before, one failed read or write gave the stick up until a restart ([#575](https://github.com/Jondalar/TRX64U-MultiCore/issues/575)).
- **`SD` is on the screen only while an SD card is in.**
- Built with SDK 0.13.0. The bitstreams are those of 0.7.0.

## New in 0.7.0

For both cores, unless a line names one.

- **LEDs of the case**: they show what you choose in the host's F8 (MultiCore 0.4.1). ZX Spectrum Next: its SD card is the hard disk lamp.
- **Sound on the optical output**: the core's sound also goes out of the optical S/PDIF output in the 3.5 mm jack.
- **Capture devices**: a steadier picture, because the vertical sync now starts together with a horizontal one.
- **Picture changes**: the host's settings `Sync pause` and `Confirm time` (F8, MultiCore 0.4.1) now also count in the core.
- **Bug report**: `Bug report` in the core's F8 now writes one to the card or stick.
- **ROM versions (ZX Spectrum)**: the menu names a known dump of a Spectrum ROM, and the host's ROM import (F8 System > `Cores and ROMs`, key **I**) finds such a dump under any file name. No file is refused for its checksum.
- Built with SDK 0.11.0.

## New in 0.6.0 (ZX Spectrum Next)

- **`Reset` starts the Next from its card**, as F1 of a real Next: its memory is cleared, the firmware of the card loads the ROMs again and its start screen shows. A card with another NextZXOS version therefore starts after a mount, without `Version mismatch`.
- **A folder as the SD card**: F1, `SD`, `Mount folder as SD card and reset` shows a folder on the SD card, a USB stick or a network drive (SMB, NFS) to the Next as its SD card, without an `.img` file. What the Next saves goes back into the folder (below).

## New in 0.5.0

- **For both FPGAs**: a release holds one file for a board with the XC7A50T (`zx.cor` or `zxnext.cor`) and one for a board with the XC7A100T (`zx_100T.cor` or `zxnext_100T.cor`), with the same version. F8 System of host 0.4.0 shows the board's FPGA. On the card the names are always `zx.cor` and `zxnext.cor`.
- **`Reset` and `Restart Core`** are the first two rows of F1. `Reset` resets the machine. `Restart Core` starts the core completely new, as from the host's menu: the core, the ROMs and the settings. The files in the media slots stay in. This needs MultiCore 0.4.0; an older host loads the ROMs again and resets the machine. The rows `Reload ROMs, reset` (ZX Spectrum) and `Restart core` in F8 are gone.
- **A web page for the running core**: open the board's address in a browser and enter the PIN of the host's page. The page shows the core's menu, media and settings. The PIN and the access key for scripts are the host's, one for all cores built with this change; host 0.4.0 sets them (F8, tab Network).
- **One MultiCore folder**: the core finds the library of the network drives in the MultiCore folder of host 0.4.0, no longer only in the flash.

## Next: a folder as the SD card

F1, `SD`, `Mount folder as SD card and reset`: choose a folder on the SD card, a USB stick or a network drive (SMB, NFS), `Use this folder`, then the size of the card in GB. The Next starts over and sees the
folder as its FAT32 card; no `.img` file is needed. For NextZXOS, copy the content of its distribution into the folder (`TBBLUE.FW` is then directly in it).

- **What the Next saves** first goes into a scratch file in the folder `trx64` of the same medium, not into your files. One second after its last write, and at eject,
  `Reset`, `Restart Core` and a change of the core, the changes go into the folder. Wait for that second before you switch the board off: what the Next wrote after the
  last save is lost, the folder stays whole. A save that a power cut interrupts is completed when a folder on that medium is mounted again.
- **A save that cannot be finished** (write protected, damaged, no rights on the server): the menu says so and the save is tried again. If a later mount is refused for it, the message names
  the folder `trx64/card0` of the medium. It can hold the only copy of a file: `n` and a number is new content, `o` and a number a file as it was before. If the save cannot be finished at all, copy everything out of it, then delete the folder `trx64/card0` and mount again.
- **What the Next deletes** is deleted in the folder. If the Next leaves its card damaged, nothing is deleted and only its good files are taken over.
- **Files changed from outside** while the folder is mounted keep their name; the version of the Next goes beside them as `name~card1.ext`, and the menu says so. This also holds
  while a save waits. The Next sees outside changes after the next mount. If you remove a file of which the Next then changes only a part, that part is saved as `name~card1.ext`, the rest of it is
  zeros, and the menu says that parts are missing.
- **One board per shared folder at a time**: the work folder `trx64/card0` is one for the whole network drive, so this also holds for two boards with different folders of the same drive.
- **Limits**: 64 MB to 128 GB, 8,192 files and folders, 4,096 in one folder, 4,096 new ones per mount. Files of 4 GB and more, names of 127 bytes and more and names FAT cannot hold (with `: * ? " < > |`, or a dot or a space at the end)
  are left out. Files whose name starts with a dot and hidden files are not shown; a folder that holds one stays when the Next deletes it. A changed file is written
  anew as a whole, also when the Next changes one byte of it: a large file takes its time and needs its own size as free space. The free space the
  Next shows is half of the medium's, because a changed file is there twice while it is saved. A saved file gets the date of the save.
- **Network drives** (SMB, NFS; F8 tab 5) work the same. A drive that is set to read only, or a folder in which the server allows
  no changes, can be read; what the Next saves is then lost at eject, and the menu says so. Writing is switched on in the host's menu, F8, `Network drives`; the rights are set on the server. While mounted, what
  the Next writes lies on the SD card or a USB stick first (`trx64/card0`). If the server does not answer, the card goes out and the menu says so; what was written is saved when the
  server is back, so do not switch off; the menu says when it is saved. A NAS whose disks sleep can take longer to answer than the Next waits: wake it first (open the folder
  in the file list), or mount the folder again. FTP folders are refused: there a file can only be fetched whole.

## ROMs

No Spectrum ROM is in this repository or in a `.cor`. Put the 48K and 128K ROM files into the core's ROM folder; the menu names a missing one. The Next takes its
ROMs from the SD image or the folder.

## Get it

Install from the host menu (F5 Download) once the core is in the [registry](https://github.com/trx64-mc/registry), or take the `.cor` of a
[release](https://github.com/trx64-mc/sinclair/releases) and copy it to `cores/` on the USB stick or the SD card. `manifest.json` and `SHA256SUMS` beside it give its SHA-256.

## Build

[BUILD.md](BUILD.md). Everything the bitstreams are built from is in this repository.

## Issues and changes

Report problems with these cores in the [issues of TRX64U MultiCore](https://github.com/Jondalar/TRX64U-MultiCore/issues), not in this repository. [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

GPL-3.0 ([LICENSE](LICENSE)). Files copied from elsewhere keep their own notices ([LICENSING.md](LICENSING.md), [PROVENANCE.md](PROVENANCE.md)).
