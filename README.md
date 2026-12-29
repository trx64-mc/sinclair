# ZX Spectrum and ZX Spectrum Next

The Sinclair ZX Spectrum 48K / 128K and the ZX Spectrum Next for TRX64U MultiCore on the C64 Ultimate and the Ultimate 64 Elite II (XC7A50T or XC7A100T).

| Core | Folder | Version |
|---|---|---|
| ZX Spectrum 48K / 128K | `cores/zx/` | 0.5.0 |
| ZX Spectrum Next | `cores/zxnext/` | 0.5.0 |

Each core is a large core: its own bitstream, its own `.cor`, its own app. State in the registry: experimental.

- ZX Spectrum: 48K and 128K, tapes and snapshots.
- ZX Spectrum Next: runs from the user's SD image.

## New in 0.5.0

- **For both FPGAs**: a release holds one file for a board with the XC7A50T (`zx.cor` or `zxnext.cor`) and one for a board with the XC7A100T (`zx_100T.cor` or `zxnext_100T.cor`), with the same version. F8 System of host 0.4.0 shows the board's FPGA. On the card the names are always `zx.cor` and `zxnext.cor`.
- **`Reset` and `Restart Core`** are the first two rows of F1. `Reset` resets the machine. `Restart Core` starts the core completely new, as from the host's menu: the core, the ROMs and the settings. The files in the media slots stay in. This needs MultiCore 0.4.0; an older host loads the ROMs again and resets the machine. The rows `Reload ROMs, reset` (ZX Spectrum) and `Restart core` in F8 are gone.
- **A web page for the running core**: open the board's address in a browser and enter the PIN of the host's page. The page shows the core's menu, media and settings. The PIN and the access key for scripts are the host's, one for all cores built with this change; host 0.4.0 sets them (F8, tab Network).
- **One MultiCore folder**: the core finds the library of the network drives in the MultiCore folder of host 0.4.0, no longer only in the flash.

## ROMs

No Spectrum ROM is in this repository or in a `.cor`. Put the 48K and 128K ROM files into the core's ROM folder; the menu names a missing one. The Next takes its
ROMs from the SD image.

## Get it

Install from the host menu (F5 Download) once the core is in the [registry](https://github.com/trx64-mc/registry), or take the `.cor` of a
[release](https://github.com/trx64-mc/sinclair/releases) and copy it to `cores/` on the USB stick or the SD card. `manifest.json` and `SHA256SUMS` beside it give its SHA-256.

## Build

[BUILD.md](BUILD.md). Everything the bitstreams are built from is in this repository.

## Issues and changes

Report problems with these cores in the [issues of TRX64U MultiCore](https://github.com/Jondalar/TRX64U-MultiCore/issues), not in this repository. [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

GPL-3.0 ([LICENSE](LICENSE)). Files copied from elsewhere keep their own notices ([LICENSING.md](LICENSING.md), [PROVENANCE.md](PROVENANCE.md)).
