// The inside of the folder card, shared by fatcard.cc (mount, read, write) and fatcard_fold.cc (the fold-back). Not for users of the library.
#ifndef FATCARD_IMPL_H
#define FATCARD_IMPL_H

#include "fatcard.h"

namespace fc {

enum { SEC = 512, NONE = 0xFFFFFFFFu, PART_LBA = 2048, NAME_BUF = 780 };      // 255 UTF-16 units are 765 bytes of UTF-8 at most
enum { H_DIR = 1, H_GONE = 2, H_KEPT = 4, H_RO = 8, H_OUT = 16 };              // OUT: it was removed outside while the card still had it; KEPT: the host object stays as it is and is no part of the card any more

struct Base {                 // an object as the card shows it at mount; never changes
    uint32_t pos, cnt;        // first cluster (of an object without one: where the next begins), clusters
    uint32_t size, date, name, parent, child, nchild, slot;
    uint8_t sfn[11], nlfn, attr;
};
struct Host {                 // the same object (the same index) as the folder holds it now; objects the machine made are appended
    uint32_t parent, cname, hname, first, size, date, sig, cgen;      // cgen: writes up to this generation are in the file; cname: the card's name, hname: the file's; date: as listed
    uint8_t fl;
};
struct Run { uint32_t lba, slot, n, gen; };
struct Meta { uint32_t lba, gen; uint8_t *p; };
struct Hnd { uint32_t h, use; CoreFile *f; };
struct Fold;

uint32_t rd16(const uint8_t *p);
uint32_t rd32(const uint8_t *p);
void wr16(uint8_t *p, uint32_t v);
void wr32(uint8_t *p, uint32_t v);
int u8_to_u16(const char *s, uint16_t *out, int max);            // units, -1: not UTF-8 or too long
int u16_to_u8(const uint16_t *s, int n, char *out, int max);     // bytes, -1: does not fit
uint8_t sfn_sum(const uint8_t *sfn);
bool is_junk(const char *name);                                 // what a PC leaves behind, never shown
uint32_t sig_add(uint32_t sig, uint32_t first, uint32_t n);
enum { SIG0 = 2166136261u };

struct Impl {
    CoreFs *fs;
    CoreIo *io;
    int unit;
    char dir[260], root[64], work[96], swork[96];               // the folder, "/usb0", "/usb0/trx64/card0", the scratch file's folder (the same one, but for a share)
    bool host_rw, base_is_root, remote, gone, told_bad;
    uint8_t told_wait;                                          // the person knows that a save waits: 1, 2 also at which path a server refuses it
    FcStats st;
    char report[400];
    // the index
    Base *b; uint32_t nb, bcap;
    Host *h; uint32_t nh, hcap;
    char *pool; uint32_t ptop, pcap;
    // the geometry
    uint32_t total, spc, rsv, fatsz, data, ncl, limit;          // sectors of the card; data: LBA of cluster 2; clusters from `limit` on are not backed by the medium and marked bad
    // what the machine wrote
    Run *r; uint32_t nr, rcap, slots; CoreFile *scratch;
    Meta *m; uint32_t nm;
    uint32_t lost[32][2], nlost; bool lost_all, lost_meta;
    uint32_t gen, done_gen;                                     // gen: counts the writes' epochs (one per fold-back), a sector with gen > done_gen is not folded back
    bool wrote; uint32_t last_write, retry_at, writes;
    char sname[16]; uint32_t wbase, told, batches; bool jbad;   // the scratch file's name; the next number of a work file; a journal that may or may not have been committed
    bool nleft;                                                 // new content of dropped runs may still be in the work folder: numbers from wbase on
    Hnd hnd[FC_HANDLES]; uint32_t use;
    uint8_t ra[FC_RA_BYTES]; uint32_t ra_h; uint32_t ra_off, ra_len, ra_next, ra_nh;
    Fold *f;

    bool scan(char *msg, int n);
    bool layout(uint64_t want, uint64_t back, char *msg, int n);
    uint32_t need_clusters(uint32_t spc) const;
    uint32_t pool_add(const char *s);
    const char *str(uint32_t o) const { return pool + o; }
    Base *add_base();
    Host *add_host();
    int find_base(uint32_t c) const;                            // the object whose clusters at mount hold c, -1
    uint32_t cl_lba(uint32_t c) const { return data + (c - 2) * spc; }
    uint32_t cl_bytes() const { return spc * SEC; }
    bool path(uint32_t h, char *out, int n) const;              // the host path now
    void synth(uint32_t lba, uint8_t *buf);
    void synth_dir(uint32_t d, uint32_t sec, uint8_t *buf);
    bool base_read(uint32_t lba, uint32_t n, uint8_t *buf, uint32_t *got);
    int find_run(uint32_t lba) const;                           // the last run at or before lba, -1
    int find_meta(uint32_t lba, bool *hit) const;
    bool view(uint32_t lba, uint32_t n, uint8_t *buf);
    bool put(uint32_t lba, const uint8_t *buf, uint32_t gen_);
    bool put_scratch(uint32_t lba, const uint8_t *buf, uint32_t gen_);
    void lose(uint32_t lba);
    void found(uint32_t lba);                                   // written again, and taken this time
    bool is_meta(uint32_t lba) const;                           // boot sectors, FAT, a folder of the mount
    bool is_lost(uint32_t lba, uint32_t n) const;
    bool is_dirty(uint32_t lba, uint32_t n, uint32_t after, uint32_t *count) const;      // written in a generation later than `after`
    bool overlaid(uint32_t lba) const;                          // in the heap or the scratch file
    uint32_t fat(uint32_t c, bool *ok);
    uint32_t fat_cache_lba; uint8_t fat_cache[SEC]; uint32_t fat_cache_w;
    CoreFile *file_of(uint32_t h);
    void close_files();
    bool pending() const;
    Impl();
    ~Impl();
};

bool root_is(const char *path, const char *name);               // the medium of the path, any case
bool local_root(const char *path);                              // on the SD card or a USB stick: no network drive can have these names (T352, ndcfg_name_ok)

extern char g_refused[];                                        // the path at which a server that answers refused the last step of a journal; empty: it was something else
extern void *g_reserve;                                         // FC_SAVE_BYTES while a card is mounted and nothing is folded back

// fatcard_fold.cc
bool fold_step(Impl &p, bool now);                              // one step; true while there is more to do now
int fold_all(Impl &p);                                          // to the end: 0 done, else it failed and stays pending
void fold_settle(Impl &p);                                      // a journal that is being carried out is finished: a file has to be read and is not where the noted steps say
void fold_where(const Impl &p, uint32_t i, char *path, int n);              // the path of a file while a journal waits in the middle: the renames that are done are followed
bool fold_applying(const Impl &p);
int here(CoreFs *fs, const char *path, bool *dir);              // 1 there, 0 not there, -1 it cannot be told
void fold_free(Impl &p);
bool journal_replay(CoreFs *fs, const char *root, const char *work, uint32_t *ops, char *msg, int n);     // false: it could not be finished
uint32_t work_clean(CoreFs *fs, const char *work, const char *keep);      // the files of the work folder but `keep`; the first number nothing left in it uses; NONE: the folder cannot be listed
void notice(const char *fmt, const char *a, uint32_t n);
void notice2(const char *fmt, const char *a, const char *b);

}

#endif
