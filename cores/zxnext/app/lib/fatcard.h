// A folder of a medium as a FAT32 memory card (T387). The sector engine (sectors.cc) mounts it through the folder disk table (folderhd_api.h) and sees a CoreFile; the machine sees a card with an MBR
// and one FAT32 partition. Nothing in this library knows a machine: any core whose sector unit is a FAT card can link it.
//   mount      the folders are listed once (names, sizes, dates), no file is read; every object gets one run of clusters. The layout stays as it is for the life of the mount.
//   read       MBR, boot sector, FATs and directories are computed from that index when they are asked for; file sectors are read from the files.
//   write      a written sector goes into the heap (FAT, directories) or a scratch file, never into a file of the folder, and is read back from there.
//   fold-back  after idle_sync_ms without a write, at eject and before a reset the card is walked from its root and the folder is brought to it (fatcard_fold.cc): new content is written to
//              files of the work folder first, then a journal of renames and patches is committed and carried out. A power cut before the commit changes nothing, one after it is made good at the next mount.
// The work folder is <root of the medium>/trx64/card<unit>.
//   a share    a folder on a network drive (SMB, NFS: a drive of the file manager with any name but SD and USB<n>) works the same, but the scratch file lies on the SD card or a USB stick, a journal
//              holds fewer changes (a read waits for it, zxn_sd.v holds the machine for 2.7 s) and "a file is not there" is believed only from a listing. An FTP folder has no free space to tell: refused.
#ifndef FATCARD_H
#define FATCARD_H

#include "folderhd_api.h"

#define FC_ENTRIES_MAX 8192               // objects in the folder tree at mount
#define FC_CREATED_MAX 4096               // objects the machine creates during one mount
#define FC_FOLDER_MAX 4096                // entries of one folder at mount: a save lists it, and the board's file manager takes a heap block for each entry
#define FC_NAME_BYTES (1u << 20)          // names
#define FC_SAVE_BYTES (1792u << 10)       // kept from the mount on and given to each fold-back, so that a save does not wait for memory; without it the mount is refused
#define FC_META_SECTORS 512               // written FAT and directory sectors kept in the heap; more go to the scratch file
#define FC_RUNS_MAX 16384                 // runs of sectors in the scratch file
#define FC_HANDLES 6
#define FC_HANDLES_NET 2                  // of a share: each open file holds up to 256 KB of read-ahead there (netshare.cc)
#define FC_RA_BYTES 4096
#define FC_CHUNK 16384
#define FC_SLICE_MS 20                    // the longest the fold-back holds the poll, one host operation aside
#define FC_BATCH 64                       // changes of one journal: a read that has to wait for it waits for this many at most
#define FC_BATCH_NET 4                    // the same on a share, where one step of a journal is about 25 round trips
#define FC_READ_MS 2200                   // a read that fails is tried again for this long (a share connects again after 2 s), then the medium counts as gone
#define FC_RETRY_MS 5000                  // the pause after a save that failed
#define FC_RETRY_SLOW_MS 30000            // the same when the medium took over a second to fail: each try stops the menu that long
#define FC_RESERVE_BYTES (16u << 20)      // space of the medium that is never promised
#define FC_MAX_MB 131072                  // 128 GB
#define FC_UNCLEAR_MS 10000               // a card in the middle of a change is left alone this long

struct FcStats {
    uint32_t entries, skipped, index_bytes, mb, spc, clusters, used;      // the mount
    uint32_t meta, runs, scratch_sectors, lost;                           // written sectors now
    uint32_t walks, runs_done, aborted, failed, replayed;
    uint32_t created, replaced, patched, moved, deleted, conflicts, kept;
    uint32_t slice_max_ms, host_reads;
};

const FolderHdApi *fatcard_table(void);
const FcStats *fatcard_stats(CoreFile *disk);
// A sentence for the person (a save that could not be kept, a file changed from outside, a journal made good), once each; null when there is none.
const char *fatcard_notice(void);
// True from a mount until the machine is let go from its next reset (fatcard_machine_started): its system still holds the old card's FAT. The core asks for the restart, serves no sector before it,
// and ejects the card when it is refused. A write that comes all the same is refused and told, never taken in silence.
bool fatcard_wants_reset(void);
void fatcard_machine_started(void);
// True once the medium of the mounted card did not answer a read: the core takes the card out of the machine, so that it sees an error and not blocks of zeros. What it wrote before stays pending and
// is saved when the medium answers again; a new mount ends it.
bool fatcard_gone(void);

#endif
