# ZX Spectrum and ZX Spectrum Next

The Sinclair ZX Spectrum 48K / 128K and the ZX Spectrum Next for TRX64U MultiCore on the C64 Ultimate and the Ultimate 64 Elite II (XC7A50T).

| Core | Folder | Version |
|---|---|---|
| ZX Spectrum 48K / 128K | `cores/zx/` | 0.4.0 |
| ZX Spectrum Next | `cores/zxnext/` | 0.4.0 |

Each core is a large core: its own bitstream, its own `.cor`, its own app. State in the registry: experimental.

- ZX Spectrum: 48K and 128K, tapes and snapshots.
- ZX Spectrum Next: runs from the user's SD image.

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
