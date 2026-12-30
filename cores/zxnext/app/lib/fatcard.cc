#include "fatcard_impl.h"
#include <new>

namespace fc {

uint32_t rd16(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8; }
uint32_t rd32(const uint8_t *p) { return rd16(p) | rd16(p + 2) << 16; }
void wr16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
void wr32(uint8_t *p, uint32_t v) { wr16(p, v); wr16(p + 2, v >> 16); }

// ---- names -------------------------------------------------------------------------------------------------------------------
int u8_to_u16(const char *s, uint16_t *out, int max)
{
    int n = 0;
    for (const uint8_t *p = (const uint8_t *)s; *p; ) {
        uint32_t c = *p++;
        int more = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : -1;
        if (more < 0) return -1;
        if (more) c &= 0x3Fu >> more;
        for (int i = 0; i < more; i++, p++) {
            if ((*p & 0xC0) != 0x80) return -1;
            c = c << 6 | (*p & 0x3F);
        }
        if (n + (c > 0xFFFF ? 2 : 1) > max || c > 0x10FFFF) return -1;
        if (c > 0xFFFF) {
            out[n++] = (uint16_t)(0xD800 + ((c - 0x10000) >> 10));
            c = 0xDC00 + ((c - 0x10000) & 0x3FF);
        }
        out[n++] = (uint16_t)c;
    }
    return n;
}

int u16_to_u8(const uint16_t *s, int n, char *out, int max)
{
    int o = 0;
    for (int i = 0; i < n; i++) {
        uint32_t c = s[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n && s[i + 1] >= 0xDC00 && s[i + 1] < 0xE000) {
            c = 0x10000 + ((c - 0xD800) << 10) + (s[++i] - 0xDC00);
        }
        int len = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
        if (o + len >= max) return -1;
        if (len == 1) {
            out[o++] = (char)c;
        } else {
            for (int k = len - 1; k > 0; k--, c >>= 6) out[o + k] = (char)(0x80 | (c & 0x3F));
            out[o] = (char)((0xF00 >> len) | c);
            o += len;
        }
    }
    out[o] = 0;
    return o;
}

uint8_t sfn_sum(const uint8_t *s)
{
    uint8_t v = 0;
    for (int i = 0; i < 11; i++) v = (uint8_t)((v >> 1 | v << 7) + s[i]);
    return v;
}

bool is_junk(const char *n)
{
    static const char *const j[] = { ".DS_Store", ".Trashes", ".fseventsd", ".Spotlight-V100", ".TemporaryItems", "System Volume Information", "Thumbs.db", "$RECYCLE.BIN", 0 };
    if (n[0] == '.' && n[1] == '_') return true;
    for (int i = 0; j[i]; i++) if (!strcasecmp(n, j[i])) return true;
    return false;
}

uint32_t sig_add(uint32_t sig, uint32_t first, uint32_t n)
{
    for (int i = 0; i < 4; i++) sig = (sig ^ ((first >> (8 * i)) & 0xFF)) * 16777619u;
    for (int i = 0; i < 4; i++) sig = (sig ^ ((n >> (8 * i)) & 0xFF)) * 16777619u;
    return sig;
}

static int sfn_char(uint32_t c)              // the 8.3 character, 0: dropped, '_' for what 8.3 cannot hold
{
    if (c >= 'a' && c <= 'z') return (int)c - 32;
    if (c == ' ' || c == '.') return 0;
    if (c < 0x21 || c > 0x7E || strchr("\"*+,/:;<=>?[\\]|", (int)c)) return '_';
    return (int)c;
}

// The 8.3 form of a name. True when it is the name itself (upper case, valid): no long name entries are needed.
static bool sfn_make(const uint16_t *u, int n, uint8_t *sfn)
{
    memset(sfn, ' ', 11);
    int dot = -1, k = 0;
    for (int i = 1; i < n; i++) if (u[i] == '.') dot = i;
    bool exact = true;
    for (int i = 0; i < (dot < 0 ? n : dot); i++) {
        int c = sfn_char(u[i]);
        if (c != (int)u[i] || k >= 8) exact = false;
        if (c && k < 8) sfn[k++] = (uint8_t)c;
    }
    if (!k) { sfn[0] = '_'; exact = false; }
    k = 8;
    for (int i = dot + 1; dot >= 0 && i < n; i++) {
        int c = sfn_char(u[i]);
        if (c != (int)u[i] || k >= 11) exact = false;
        if (c && k < 11) sfn[k++] = (uint8_t)c;
    }
    return exact && !(dot >= 0 && k == 8);
}

// ---- the index ---------------------------------------------------------------------------------------------------------------
uint32_t Impl::pool_add(const char *s)
{
    uint32_t l = (uint32_t)strlen(s) + 1;
    if (ptop + l > pcap) {
        uint32_t nc = pcap ? pcap * 2 : 16384;
        while (nc < ptop + l) nc *= 2;
        char *q = nc > FC_NAME_BYTES ? 0 : (char *)realloc(pool, nc);
        if (!q) return NONE;
        pool = q; pcap = nc;
    }
    memcpy(pool + ptop, s, l);
    ptop += l;
    return ptop - l;
}

template <class T> static T *grow(T *&a, uint32_t &n, uint32_t &cap, uint32_t max)
{
    if (n >= cap) {
        uint32_t nc = cap ? cap * 2 : 256;
        if (nc > max) nc = max;
        T *q = n >= nc ? 0 : (T *)realloc(a, nc * sizeof(T));
        if (!q) return 0;
        a = q; cap = nc;
    }
    memset(&a[n], 0, sizeof(T));
    return &a[n++];
}
Base *Impl::add_base() { return grow(b, nb, bcap, FC_ENTRIES_MAX + 1); }
Host *Impl::add_host() { return grow(h, nh, hcap, FC_ENTRIES_MAX + 1 + FC_CREATED_MAX); }

bool Impl::path(uint32_t i, char *out, int n) const
{
    uint32_t chain[64];
    int d = 0;
    for (; i; i = h[i].parent) {
        if (d == 64) return false;
        chain[d++] = i;
    }
    int l = snprintf(out, n, "%s", dir);
    while (d-- && l < n) l += snprintf(out + l, n - l, "/%s", str(h[chain[d]].hname));
    return l < n;
}

bool root_is(const char *path, const char *name)
{
    size_t l = strlen(name);
    return path[0] == '/' && !strncasecmp(path + 1, name, l) && (!path[1 + l] || path[1 + l] == '/');
}

bool local_root(const char *path)
{
    if (root_is(path, "SD")) return true;
    if (path[0] != '/' || strncasecmp(path + 1, "USB", 3)) return false;
    const char *s = path + 4;
    while (*s >= '0' && *s <= '9') s++;
    return !*s || *s == '/';
}

// A server's file system takes names that FAT has no form for.
static bool fat_name(const char *s)
{
    size_t l = strlen(s);
    for (const char *c = s; *c; c++) if ((uint8_t)*c < 32 || strchr("\\:*?\"<>|", *c)) return false;
    return l && s[l - 1] != '.' && s[l - 1] != ' ';
}

static uint32_t fold_hash(const char *s)
{
    uint32_t v = SIG0;
    for (; *s; s++) v = (v ^ (uint8_t)(*s >= 'A' && *s <= 'Z' ? *s + 32 : *s)) * 16777619u;
    return v;
}

struct Left { uint32_t junk, big, name, bad, twin, deep, many; char first[40]; };
static void leave(uint32_t &n, Left &l, const char *name)
{
    n++;
    if (!l.first[0]) fs_short_name(l.first, sizeof(l.first), name);
}

bool Impl::scan(char *msg, int mn)
{
    Left left;
    memset(&left, 0, sizeof(left));
    Base *r0 = add_base();
    Host *h0 = add_host();
    uint32_t cap = 512, e0 = pool_add("");
    FsEntryShort *e = (FsEntryShort *)malloc(cap * sizeof(*e));
    bool ok = r0 && h0 && e && e0 != NONE;
    if (ok) { b[0].attr = 0x10; h[0].fl = H_DIR; }
    if (!ok) snprintf(msg, mn, "Not enough memory for this folder.");
    for (uint32_t d = 0; ok && d < nb; d++) {
        if (!(b[d].attr & 0x10)) continue;
        char p[FS_PATH_MAX];
        if (!path(d, p, sizeof(p) - 60)) { leave(left.deep, left, str(b[d].name)); continue; }
        int n;
        while ((n = fs->list_short(p, e, (int)cap)) == (int)cap && cap <= FC_ENTRIES_MAX) {
            FsEntryShort *q = (FsEntryShort *)realloc(e, cap * 4 * sizeof(*e));
            if (!q) { n = -2; break; }
            e = q; cap *= 4;
        }
        if (n < 0) {
            snprintf(msg, mn, n == -2 ? "Not enough memory for this folder." : "%s: the folder cannot be read.", d ? str(b[d].name) : dir);
            ok = false;
            break;
        }
        if (n > FC_FOLDER_MAX) {
            snprintf(msg, mn, "%s has more than %u entries: use sub-folders.", d ? str(b[d].name) : "This folder", (unsigned)FC_FOLDER_MAX);
            ok = false;
            break;
        }
        bool cut = false;
        for (int i = 0; i < n; i++) cut = cut || e[i].cut;
        FsEntry *full = cut ? (FsEntry *)malloc((uint32_t)n * sizeof(FsEntry)) : 0;      // only a folder with a name over 55 characters is listed with whole names
        int nf = full ? fs->list(p, full, n) : 0;
        uint32_t slot = d ? 2 : 1, first = nb, sn = 16;
        while (sn < (uint32_t)n * 2) sn *= 2;
        uint32_t *seen = remote ? (uint32_t *)calloc(sn, 4) : 0;             // a server can hold two names that differ only in case: the card shows the first
        if (remote && !seen) { snprintf(msg, mn, "Not enough memory for this folder."); ok = false; }
        for (int i = 0; i < n && ok; i++) {
            const char *nm = e[i].cut && nf == n ? full[i].name : e[i].name;
            uint16_t u[256];
            int ul = u8_to_u16(nm, u, 255);
            if (is_junk(nm) || (d == 0 && base_is_root && e[i].dir && !strcasecmp(nm, "trx64"))) { left.junk++; continue; }
            if (ul <= 0 || (e[i].cut && nf != n) || strlen(nm) >= 127) { leave(left.name, left, nm); continue; }      // the board's file manager cuts a name at 128 bytes
            if (!e[i].dir && (!fs_size_known(e[i].size) || e[i].size > 0xFFFFFFFFull)) { leave(left.big, left, nm); continue; }
            if (!fat_name(nm)) { leave(left.bad, left, nm); continue; }
            uint32_t sat = seen ? fold_hash(nm) & (sn - 1) : 0;
            while (seen && seen[sat] && strcasecmp(str(b[seen[sat]].name), nm)) sat = (sat + 1) & (sn - 1);
            if (seen && seen[sat]) { leave(left.twin, left, nm); continue; }
            uint8_t sfn[11];
            uint32_t nl = sfn_make(u, ul, sfn) ? 0 : (uint32_t)(ul + 12) / 13;
            if (slot + nl + 1 > 65536) { leave(left.many, left, nm); continue; }                                        // a FAT directory ends at 2 MB
            uint32_t s = pool_add(nm);
            Base *nbp = s == NONE ? 0 : add_base();
            Host *nhp = nbp ? add_host() : 0;
            if (!nhp) {
                snprintf(msg, mn, nb > FC_ENTRIES_MAX ? "This folder has more than %u files and folders." : "Not enough memory for this folder (after %u files).", (unsigned)(nb - 1));
                ok = false;
                break;
            }
            nbp->name = s; nbp->parent = d; nbp->slot = slot; nbp->nlfn = (uint8_t)nl;
            nbp->size = e[i].dir ? 0 : (uint32_t)e[i].size;
            nbp->date = e[i].fdate ? (uint32_t)e[i].fdate << 16 | e[i].ftime : 0x00210000u;
            nbp->attr = (uint8_t)((e[i].dir ? 0x10 : 0x20) | (e[i].attr & FS_ATTR_RDONLY ? 1 : 0) | (e[i].attr & FS_ATTR_HIDDEN ? 2 : 0) | (e[i].attr & FS_ATTR_SYSTEM ? 4 : 0));
            memcpy(nbp->sfn, sfn, 11);
            nhp->parent = d; nhp->cname = nhp->hname = s; nhp->size = nbp->size;
            nhp->date = (uint32_t)e[i].fdate << 16 | e[i].ftime;
            nhp->fl = (uint8_t)((e[i].dir ? H_DIR : 0) | (e[i].attr & FS_ATTR_RDONLY ? H_RO : 0));
            slot += nl + 1;
            if (seen) seen[sat] = nb - 1;
        }
        free(full);
        free(seen);
        b[d].child = first; b[d].nchild = nb - first; b[d].size = slot;      // of a folder: its directory entries, until the layout
        // the generated 8.3 names, unique in the folder: the names that are 8.3 themselves come first
        uint32_t nc = nb - first, tn = 16;
        while (tn < nc * 2) tn *= 2;
        uint32_t *t = ok && nc ? (uint32_t *)calloc(tn, 4) : 0;
        if (ok && nc && !t) { snprintf(msg, mn, "Not enough memory for this folder."); ok = false; }
        for (int pass = 0; t && pass < 2; pass++) {
            for (uint32_t i = first; i < nb; i++) {
                if ((b[i].nlfn != 0) != (pass == 1)) continue;
                uint8_t *s = b[i].sfn, stem[8];
                memcpy(stem, s, 8);
                for (uint32_t k = 0; ; k++) {
                    if (pass && k) {
                        char tail[9];
                        int tl = snprintf(tail, sizeof(tail), "~%u", (unsigned)k), sl = 0;
                        while (sl < 8 - tl && stem[sl] != ' ') sl++;
                        memset(s, ' ', 8);
                        memcpy(s, stem, sl);
                        memcpy(s + sl, tail, tl);
                    } else if (pass) {
                        // a name that fits 8.3 but for its case keeps its letters; the others get a number at once
                        uint16_t u[256];
                        int ul = u8_to_u16(str(b[i].name), u, 255);
                        for (int q = 0; q < ul; q++) if (u[q] >= 'a' && u[q] <= 'z') u[q] -= 32;
                        uint8_t x[11];
                        if (!sfn_make(u, ul, x)) continue;
                    }
                    uint32_t at = sig_add(sig_add(SIG0, rd32(s), rd32(s + 4)), rd32(s + 7), 0) & (tn - 1);
                    while (t[at] && memcmp(b[t[at]].sfn, s, 11)) at = (at + 1) & (tn - 1);
                    if (!t[at]) { t[at] = i; break; }
                    if (!pass) break;                                        // two names of one case-folded form cannot be in one folder
                }
            }
        }
        free(t);
    }
    free(e);
    int l = 0;
    report[0] = 0;
    struct { uint32_t n; const char *t; } w[] = { { left.big, "of 4 GB and more" }, { left.name, "with a name that is too long" }, { left.bad, "with a name FAT cannot hold" }, { left.twin, "named twice but for the case" }, { left.deep, "in folders too deep" }, { left.many, "over the folder limit" } };
    for (int i = 0; i < 6; i++) {
        st.skipped += w[i].n;
        if (w[i].n) l += snprintf(report + l, sizeof(report) - l, "%s%u %s", l ? ", " : "left out: ", (unsigned)w[i].n, w[i].t);
    }
    if (l) snprintf(report + l, sizeof(report) - l, " (%s)", left.first);
    return ok;
}

// ---- the geometry ------------------------------------------------------------------------------------------------------------
static uint32_t spc_for(uint32_t mb) { return mb <= 128 ? 1 : mb <= 256 ? 2 : mb <= 512 ? 4 : mb <= 8192 ? 8 : mb <= 16384 ? 16 : mb <= 32768 ? 32 : 64; }

uint32_t Impl::need_clusters(uint32_t s) const
{
    uint64_t n = 0, cb = (uint64_t)s * SEC;
    for (uint32_t i = 0; i < nb; i++) n += ((b[i].attr & 0x10 ? (uint64_t)b[i].size * 32 : b[i].size) + cb - 1) / cb;
    return n > 0x0FFFFFF0u ? 0x0FFFFFF0u : (uint32_t)n;
}

// `want`: the card's size; `back`: how much more the medium can take. A folder that needs more than `want` gets a larger card.
bool Impl::layout(uint64_t want, uint64_t back, char *msg, int mn)
{
    uint32_t mb = (uint32_t)(want >> 20) < 64 ? 64 : (uint32_t)(want >> 20), used = 0;
    for (;;) {
        if (mb > FC_MAX_MB) {
            snprintf(msg, mn, "This folder is larger than the largest card (128 GB).");
            return false;
        }
        spc = spc_for(mb);
        total = mb * 2048;
        used = need_clusters(spc);
        uint32_t part = total - PART_LBA;
        fatsz = ((part / spc + 2) * 4 + SEC - 1) / SEC;
        rsv = 32 + (spc - (PART_LBA + 32 + 2 * fatsz) % spc) % spc;
        ncl = (part - rsv - 2 * fatsz) / spc;
        if (used <= ncl) break;
        uint32_t grown = (uint32_t)(((uint64_t)used * spc) >> 11);
        mb = (grown > mb ? grown : mb) + 64;
    }
    data = PART_LBA + rsv + 2 * fatsz;
    uint32_t c = 2;
    for (uint32_t i = 0; i < nb; i++) {
        uint64_t bytes = b[i].attr & 0x10 ? (uint64_t)b[i].size * 32 : b[i].size;
        b[i].pos = c;
        b[i].cnt = (uint32_t)((bytes + cl_bytes() - 1) / cl_bytes());
        c += b[i].cnt;
        h[i].first = b[i].cnt ? b[i].pos : 0;
        h[i].sig = b[i].cnt ? sig_add(SIG0, b[i].pos, b[i].cnt) : (uint32_t)SIG0;
        if (b[i].attr & 0x10) b[i].size = 0;
    }
    uint64_t fr = back / cl_bytes();
    limit = fr >= ncl + 2 - c ? ncl + 2 : c + (uint32_t)fr;
    st.entries = nb - 1; st.mb = mb; st.spc = spc; st.clusters = ncl; st.used = used;
    st.index_bytes = nb * (uint32_t)(sizeof(Base) + sizeof(Host)) + ptop;
    return true;
}

int Impl::find_base(uint32_t c) const
{
    uint32_t lo = 0, hi = nb;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        if (b[mid].pos <= c) lo = mid + 1; else hi = mid;
    }
    return lo && c < b[lo - 1].pos + b[lo - 1].cnt ? (int)lo - 1 : -1;
}

// ---- the computed sectors ----------------------------------------------------------------------------------------------------
static void dirent(uint8_t *e, const uint8_t *sfn, uint8_t attr, uint32_t date, uint32_t first, uint32_t size)
{
    memset(e, 0, 32);
    memcpy(e, sfn, 11);
    e[11] = attr;
    wr16(e + 14, date); wr16(e + 16, date >> 16); wr16(e + 18, date >> 16);
    wr16(e + 20, first >> 16);
    wr16(e + 22, date); wr16(e + 24, date >> 16);
    wr16(e + 26, first);
    wr32(e + 28, size);
}

void Impl::synth_dir(uint32_t d, uint32_t sec, uint8_t *buf)
{
    memset(buf, 0, SEC);
    uint32_t s = sec * 16, end = s + 16, lo = b[d].child, hi = lo + b[d].nchild;
    for (; s < end && s < (d ? 2u : 1u); s++) {
        uint8_t *e = buf + (s & 15) * 32;
        if (!d) {
            dirent(e, (const uint8_t *)"TRX64 CARD ", 0x08, 0x00210000u, 0, 0);
        } else {
            uint32_t up = b[d].parent;                         // 0 (the root) is written as cluster 0, as FAT32 wants it
            dirent(e, (const uint8_t *)(s ? "..         " : ".          "), 0x10, b[d].date, s ? (up ? b[up].pos : 0) : b[d].pos, 0);
        }
    }
    uint32_t a = lo, z = hi;
    while (a < z) {                                            // the first child whose entries end behind s
        uint32_t mid = (a + z) / 2;
        if (b[mid].slot + b[mid].nlfn < s) a = mid + 1; else z = mid;
    }
    for (; a < hi && s < end; a++) {
        const Base &x = b[a];
        uint16_t u[256 + 13];
        int ul = 0;
        if (x.nlfn) {
            memset(u, 0xFF, sizeof(u));
            ul = u8_to_u16(str(x.name), u, 255);
            u[ul] = 0;
            if (ul % 13 == 0) u[ul] = 0xFFFF;
        }
        for (; s < end && s <= x.slot + x.nlfn; s++) {
            uint8_t *e = buf + (s & 15) * 32;
            uint32_t k = x.slot + x.nlfn - s;                  // 0: the 8.3 entry, k: the long name's part k
            if (!k) {
                dirent(e, x.sfn, x.attr, x.date, x.cnt ? x.pos : 0, x.attr & 0x10 ? 0 : x.size);
                continue;
            }
            static const uint8_t at[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
            memset(e, 0, 32);
            e[0] = (uint8_t)(k | (k == x.nlfn ? 0x40 : 0));
            e[11] = 0x0F;
            e[13] = sfn_sum(x.sfn);
            for (int i = 0; i < 13; i++) wr16(e + at[i], u[(k - 1) * 13 + i]);
        }
    }
}

void Impl::synth(uint32_t lba, uint8_t *buf)
{
    memset(buf, 0, SEC);
    if (lba == 0) {
        uint8_t *e = buf + 446;
        e[1] = e[5] = 0xFE; e[2] = e[6] = e[3] = e[7] = 0xFF;   // the CHS values that say "use the LBA"
        e[4] = 0x0C;
        wr32(e + 8, PART_LBA);
        wr32(e + 12, total - PART_LBA);
        wr32(buf + 440, 0x54525836u);
        buf[510] = 0x55; buf[511] = 0xAA;
        return;
    }
    if (lba < PART_LBA) return;
    uint32_t r = lba - PART_LBA;
    if (r == 0 || r == 6) {
        memcpy(buf, "\xEB\x58\x90" "MSWIN4.1", 11);
        wr16(buf + 11, SEC);
        buf[13] = (uint8_t)spc;
        wr16(buf + 14, rsv);
        buf[16] = 2;
        buf[21] = 0xF8;
        wr16(buf + 24, 63); wr16(buf + 26, 255);
        wr32(buf + 28, PART_LBA);
        wr32(buf + 32, total - PART_LBA);
        wr32(buf + 36, fatsz);
        wr32(buf + 44, 2);
        wr16(buf + 48, 1); wr16(buf + 50, 6);
        buf[64] = 0x80; buf[66] = 0x29;
        wr32(buf + 67, 0x38373354u);
        memcpy(buf + 71, "TRX64 CARD FAT32   ", 19);
        buf[510] = 0x55; buf[511] = 0xAA;
    } else if (r == 1 || r == 7) {
        wr32(buf, 0x41615252u); wr32(buf + 484, 0x61417272u);
        uint32_t used = b[nb - 1].pos + b[nb - 1].cnt;
        wr32(buf + 488, limit - used); wr32(buf + 492, limit > used ? used : 2);
        buf[510] = 0x55; buf[511] = 0xAA;
    } else if (r >= rsv && r < rsv + 2 * fatsz) {
        uint32_t c = ((r - rsv) % fatsz) * 128;
        for (int i = 0; i < 128; i++, c++) {
            uint32_t v = 0;
            if (c < 2) {
                v = c ? 0x0FFFFFFFu : 0x0FFFFFF8u;
            } else if (c >= limit) {
                v = c < ncl + 2 ? 0x0FFFFFF7u : 0;
            } else {
                int n = find_base(c);
                if (n >= 0) {
                    uint32_t last = b[n].pos + b[n].cnt - 1;
                    for (; i < 128 && c < last; i++, c++) wr32(buf + i * 4, c + 1);
                    if (i == 128) break;
                    v = 0x0FFFFFFFu;
                }
            }
            wr32(buf + i * 4, v);
        }
    }
}

// ---- the files behind the clusters -------------------------------------------------------------------------------------------
CoreFile *Impl::file_of(uint32_t i)
{
    int lru = 0;
    for (int k = 0; k < (remote ? FC_HANDLES_NET : FC_HANDLES); k++) {
        if (hnd[k].f && hnd[k].h == i) { hnd[k].use = ++use; return hnd[k].f; }
        if (!hnd[k].f || (hnd[lru].f && hnd[k].use < hnd[lru].use)) lru = k;
    }
    char p[FS_PATH_MAX];
    if (!path(i, p, sizeof(p))) return 0;
    fold_where(*this, p, sizeof(p));
    CoreFile *f = fs->open(p, false);
    if (!f) return 0;
    if (hnd[lru].f) fs->close(hnd[lru].f);
    hnd[lru].f = f; hnd[lru].h = i; hnd[lru].use = ++use;
    return f;
}

void Impl::close_files()
{
    for (int k = 0; k < FC_HANDLES; k++) if (hnd[k].f) { fs->close(hnd[k].f); hnd[k].f = 0; }
    ra_len = 0; ra_nh = NONE;
}

// Up to n sectors of the data area as they were at mount: *got of them, at least one.
bool Impl::base_read(uint32_t lba, uint32_t n, uint8_t *buf, uint32_t *got)
{
    uint32_t c = (lba - data) / spc + 2;
    int i = c < ncl + 2 ? find_base(c) : -1;
    if (i < 0) { memset(buf, 0, SEC); *got = 1; return true; }
    uint32_t k = lba - cl_lba(b[i].pos);
    if (b[i].attr & 0x10) { synth_dir((uint32_t)i, k, buf); *got = 1; return true; }
    uint32_t len = b[i].cnt * spc - k;
    if (n > len) n = len;
    *got = n;
    uint32_t off = k * SEC;
    memset(buf, 0, n * SEC);
    if (k * (uint64_t)SEC >= b[i].size || (h[i].fl & H_GONE)) return true;
    fold_settle(*this, false);                                              // no file is on its way between two names now, or it is known where it waits (fold_where)
    if (h[i].fl & H_GONE) return true;
    CoreFile *f = file_of((uint32_t)i);
    uint64_t fr;
    if (!f && fold_applying(*this) && fs->free_bytes(dir, &fr)) {           // a step that was done and could not be noted
        fold_settle(*this, true);
        if (h[i].fl & H_GONE) return true;
        f = file_of((uint32_t)i);
    }
    if (!f) return false;
    uint64_t fsz = f->size();
    uint32_t bytes = off >= fsz ? 0 : fsz - off < n * SEC ? (uint32_t)(fsz - off) : n * SEC;
    if (!bytes) return true;
    bool seq = ra_nh == (uint32_t)i && ra_next == off;
    ra_nh = (uint32_t)i; ra_next = off + bytes;
    if (ra_len && ra_h == (uint32_t)i && off >= ra_off && off + bytes <= ra_off + ra_len) { memcpy(buf, ra + (off - ra_off), bytes); return true; }
    st.host_reads++;
    if (seq && bytes <= SEC && fsz - off > SEC) {                           // the read goes on where the last one ended: a few sectors at once
        uint32_t want = fsz - off < FC_RA_BYTES ? (uint32_t)(fsz - off) : FC_RA_BYTES;
        ra_len = 0;
        if (!f->read(off, ra, want)) return false;
        ra_h = (uint32_t)i; ra_off = off; ra_len = want;
        memcpy(buf, ra, bytes);
        return true;
    }
    return f->read(off, buf, bytes);
}

// ---- what the machine wrote --------------------------------------------------------------------------------------------------
int Impl::find_run(uint32_t lba) const
{
    uint32_t lo = 0, hi = nr;
    while (lo < hi) { uint32_t mid = (lo + hi) / 2; if (r[mid].lba <= lba) lo = mid + 1; else hi = mid; }
    return (int)lo - 1;
}

int Impl::find_meta(uint32_t lba, bool *hit) const
{
    uint32_t lo = 0, hi = nm;
    while (lo < hi) { uint32_t mid = (lo + hi) / 2; if (m[mid].lba < lba) lo = mid + 1; else hi = mid; }
    *hit = lo < nm && m[lo].lba == lba;
    return (int)lo;
}

bool Impl::overlaid(uint32_t lba) const
{
    bool hit;
    find_meta(lba, &hit);
    int k = find_run(lba);
    return hit || (k >= 0 && lba < r[k].lba + r[k].n);
}

bool Impl::view(uint32_t lba, uint32_t n, uint8_t *buf)
{
    while (n) {
        uint32_t got = 1;
        bool hit;
        int k = find_meta(lba, &hit);
        if (hit) {
            memcpy(buf, m[k].p, SEC);
        } else {
            uint32_t span = k < (int)nm && m[k].lba - lba < n ? m[k].lba - lba : n;
            int q = find_run(lba);
            if (q >= 0 && lba < r[q].lba + r[q].n) {
                got = r[q].lba + r[q].n - lba;
                if (got > span) got = span;
                if (!scratch || !scratch->read((uint64_t)(r[q].slot + (lba - r[q].lba)) * SEC, buf, got * SEC)) return false;
            } else {
                if (q + 1 < (int)nr && r[q + 1].lba - lba < span) span = r[q + 1].lba - lba;
                if (lba < data) synth(lba, buf);
                else if (!base_read(lba, span, buf, &got)) return false;
            }
        }
        lba += got; n -= got; buf += got * SEC;
    }
    return true;
}

bool Impl::put_scratch(uint32_t lba, const uint8_t *buf, uint32_t g)
{
    if (!host_rw) return false;
    if (!scratch) {
        char p[140];
        static const uint8_t zero[SEC] = { 0 };
        snprintf(p, sizeof(p), "%s/%s", swork, sname);
        if (!fs->save(p, zero, SEC) || !(scratch = fs->open(p, true))) return false;
        if (!scratch->writable()) { fs->close(scratch); scratch = 0; return false; }
        slots = 1;
    }
    int k = find_run(lba);
    if (k >= 0 && lba < r[k].lba + r[k].n) {
        uint32_t at = lba - r[k].lba;
        if (!scratch->write((uint64_t)(r[k].slot + at) * SEC, buf, SEC)) return false;
        if (r[k].gen == g) return true;
        // the run is split so that only this sector counts as new; without room for that the whole run does
        uint32_t extra = (at ? 1 : 0) + (at + 1 < r[k].n ? 1 : 0);
        while (nr + extra > rcap && rcap < FC_RUNS_MAX) {
            uint32_t nc = rcap ? rcap * 2 : 256;
            Run *q = (Run *)realloc(r, nc * sizeof(Run));
            if (!q) break;
            r = q; rcap = nc;
        }
        if (nr + extra > rcap) { r[k].gen = g; return true; }
        Run o = r[k];
        memmove(&r[k + 1 + extra], &r[k + 1], (nr - (uint32_t)k - 1) * sizeof(Run));
        nr += extra;
        if (at) { r[k].n = at; k++; }
        r[k].lba = lba; r[k].slot = o.slot + at; r[k].n = 1; r[k].gen = g;
        if (at + 1 < o.n) { r[k + 1].lba = lba + 1; r[k + 1].slot = o.slot + at + 1; r[k + 1].n = o.n - at - 1; r[k + 1].gen = o.gen; }
        return true;
    }
    bool join = k >= 0 && r[k].lba + r[k].n == lba && r[k].slot + r[k].n == slots && r[k].gen == g;
    if (!join && nr >= rcap) {
        uint32_t nc = rcap ? rcap * 2 : 256;
        Run *q = nc > FC_RUNS_MAX ? 0 : (Run *)realloc(r, nc * sizeof(Run));
        if (!q) return false;
        r = q; rcap = nc;
    }
    if (!scratch->write((uint64_t)slots * SEC, buf, SEC)) return false;
    if (join) {
        r[k].n++;
    } else {
        memmove(&r[k + 2], &r[k + 1], (nr - (uint32_t)(k + 1)) * sizeof(Run));
        r[k + 1].lba = lba; r[k + 1].slot = slots; r[k + 1].n = 1; r[k + 1].gen = g;
        nr++;
    }
    slots++;
    return true;
}

bool Impl::put(uint32_t lba, const uint8_t *buf, uint32_t g)
{
    bool hit;
    int k = find_meta(lba, &hit);
    if (hit) { memcpy(m[k].p, buf, SEC); m[k].gen = g; return true; }
    int bi = lba >= data ? find_base((lba - data) / spc + 2) : -1;
    bool meta = lba < data || (bi >= 0 && (b[bi].attr & 0x10));
    int q = find_run(lba);
    bool in_run = q >= 0 && lba < r[q].lba + r[q].n;
    if (!in_run && (meta || !host_rw) && nm < FC_META_SECTORS) {
        uint8_t *s = (uint8_t *)malloc(SEC);
        if (s) {
            memcpy(s, buf, SEC);
            memmove(&m[k + 1], &m[k], (nm - (uint32_t)k) * sizeof(Meta));
            m[k].lba = lba; m[k].gen = g; m[k].p = s;
            nm++;
            return true;
        }
    }
    return put_scratch(lba, buf, g);
}

// A sector the medium did not take: the file it belongs to is not folded back while the machine does not write it again.
void Impl::lose(uint32_t lba)
{
    st.lost++;
    if (is_meta(lba)) lost_meta = true;
    if (is_lost(lba, 1)) return;
    if (nlost && lost[nlost - 1][0] + lost[nlost - 1][1] == lba) { lost[nlost - 1][1]++; return; }
    if (nlost == 32) { lost_all = true; return; }
    lost[nlost][0] = lba; lost[nlost++][1] = 1;
}

bool Impl::is_meta(uint32_t lba) const
{
    int bi = lba >= data ? find_base((lba - data) / spc + 2) : -1;
    return lba < data || (bi >= 0 && (b[bi].attr & 0x10));
}

void Impl::found(uint32_t lba)
{
    for (uint32_t i = 0; i < nlost; i++) {
        uint32_t a = lost[i][0], n = lost[i][1], at = lba - a;
        if (lba < a || at >= n) continue;
        if (at && at + 1 < n) {                                             // out of the middle: two ranges; without room for that it stays lost
            if (nlost == 32) return;
            lost[nlost][0] = lba + 1; lost[nlost++][1] = n - at - 1;
            lost[i][1] = at;
        } else {
            if (!at) lost[i][0]++;
            if (!--lost[i][1]) { nlost--; lost[i][0] = lost[nlost][0]; lost[i][1] = lost[nlost][1]; }
        }
        lost_meta = false;
        for (uint32_t k = 0; k < nlost; k++) for (uint32_t s = 0; s < lost[k][1] && !lost_meta; s++) lost_meta = is_meta(lost[k][0] + s);
        return;
    }
}

bool Impl::is_lost(uint32_t lba, uint32_t n) const
{
    if (lost_all) return true;
    for (uint32_t i = 0; i < nlost; i++) if (lost[i][0] < lba + n && lba < lost[i][0] + lost[i][1]) return true;
    return false;
}

bool Impl::is_dirty(uint32_t lba, uint32_t n, uint32_t after, uint32_t *count) const
{
    uint32_t c = 0;
    bool hit;
    for (uint32_t k = (uint32_t)find_meta(lba, &hit); k < nm && m[k].lba < lba + n; k++) if (m[k].gen > after) c++;
    int q = find_run(lba);
    for (uint32_t k = q < 0 ? 0 : (uint32_t)q; k < nr && r[k].lba < lba + n; k++) {
        uint32_t a = r[k].lba > lba ? r[k].lba : lba, z = r[k].lba + r[k].n < lba + n ? r[k].lba + r[k].n : lba + n;
        if (a < z && r[k].gen > after) c += z - a;
    }
    if (count) *count += c;
    return c != 0;
}

uint32_t Impl::fat(uint32_t c, bool *ok)
{
    uint32_t lba = PART_LBA + rsv + c / 128;
    if (fat_cache_lba != lba || fat_cache_w != writes) {
        fat_cache_lba = 0;
        if (!view(lba, 1, fat_cache)) { *ok = false; return 0; }
        fat_cache_lba = lba; fat_cache_w = writes;
    }
    return rd32(fat_cache + (c % 128) * 4) & 0x0FFFFFFFu;
}

Impl::Impl()
{
    memset((void *)this, 0, sizeof(*this));                       // plain data only: no virtual function, no member with a constructor
    gen = 1;
    ra_nh = NONE;
}

bool Impl::pending() const { return host_rw && (f || wrote); }

Impl::~Impl()
{
    fold_free(*this);
    close_files();
    if (scratch) fs->close(scratch);
    if (host_rw) {
        char s[140];
        snprintf(s, sizeof(s), "%s/%s", swork, sname);
        fs->remove(s);
    }
    for (uint32_t i = 0; i < nm; i++) free(m[i].p);
    free(m); free(r); free(b); free(h); free(pool);
}

// ---- the disk ----------------------------------------------------------------------------------------------------------------
static bool g_want_reset, g_told_early;
void *g_reserve;
static char g_notice[4][200];
static int g_nin, g_nout;

static void told(void)
{
    printf("[card] %s\n", g_notice[g_nin & 3]);
    if (g_nin - g_nout < 3) g_nin++;                               // a line too many is on the console only
}
void notice(const char *fmt, const char *a, uint32_t n)
{
    char nm[64];
    fs_short_name(nm, sizeof(nm), a);
    snprintf(g_notice[g_nin & 3], sizeof(g_notice[0]), fmt, nm, (unsigned)n);
    told();
}
void notice2(const char *fmt, const char *a, const char *b)
{
    char nm[64];
    fs_short_name(nm, sizeof(nm), a);
    snprintf(g_notice[g_nin & 3], sizeof(g_notice[0]), fmt, nm, b);
    told();
}

class FatCard : public CoreFile {
public:
    Impl p;
    uint64_t size() { return (uint64_t)p.total * SEC; }
    bool writable() { return true; }
    bool read(uint64_t off, void *buf, uint32_t len)
    {
        if ((off | len) & (SEC - 1)) {                             // a reader inside the application (zxnext_fw.h) asks for bytes
            uint8_t s[SEC], *o = (uint8_t *)buf;
            while (len) {
                uint32_t in = (uint32_t)(off & (SEC - 1)), n = SEC - in < len ? SEC - in : len;
                if (off >= size() || !p.view((uint32_t)(off / SEC), 1, s)) return false;
                memcpy(o, s + in, n);
                off += n; o += n; len -= n;
            }
            return true;
        }
        return off + len <= size() && fetch((uint32_t)(off / SEC), len / SEC, (uint8_t *)buf);
    }
    // For the machine. A file that cannot be read is told; a medium that does not answer is tried again for FC_READ_MS and then counts as gone for this mount.
    bool fetch(uint32_t lba, uint32_t n, uint8_t *buf)
    {
        if (p.gone) return false;
        const uint32_t t0 = p.io->now_ms();
        for (bool last = false;;) {
            if (p.view(lba, n, buf)) return true;
            if (last) {
                if (!p.told_bad) notice("Card: a file in %s cannot be read, the machine gets zeros for it", p.dir, 0u);
                p.told_bad = true;
                return false;
            }
            uint64_t fr;
            if (p.io->now_ms() - t0 >= FC_READ_MS) break;
            last = p.fs->free_bytes(p.dir, &fr);                   // the medium is there: once more, then it is the file
            if (!last) p.io->delay_ms(50);
        }
        p.gone = true;
        notice(p.pending() ? "Card: %s does not answer, the card is out. What was written waits for it: do not switch off" : "Card: %s does not answer, the card is out. Mount the folder again", p.root + 1, 0u);
        if (p.pending() && !p.told_wait) p.told_wait = 1;
        return false;
    }
    bool write(uint64_t off, const void *buf, uint32_t len)
    {
        if (((off | len) & (SEC - 1)) || off + len > size()) return false;
        if (g_want_reset) {                                        // the old system writes by the old card's FAT: that must not go onto this one, and the person is told
            if (!g_told_early) notice("Card: the machine wrote before it had started over with %s: that is not kept", p.dir, 0u);
            g_told_early = true;
            return false;
        }
        if (p.gone) return false;                                  // told already; what follows a block that could not be read is not to be trusted
        for (uint32_t i = 0; i < len / SEC; i++) {
            uint32_t lba = (uint32_t)(off / SEC) + i;
            p.writes++;
            p.last_write = p.io->now_ms();
            p.wrote = true;
            if (!p.put(lba, (const uint8_t *)buf + i * SEC, p.gen)) {
                if (!p.st.lost) notice(p.host_rw ? "Card: %s is full or gone, what the machine saves now is not kept" : "Card: %s is read only, the machine's changes are not kept", (p.host_rw ? p.swork : p.root) + 1, 0u);
                p.lose(lba);
                return false;
            }
            if (p.nlost) p.found(lba);
        }
        return true;
    }
    bool sync() { return fold_all(p) == 0; }
};

static FatCard *g_card;

static FatCard *make(void)                                         // the board's library has no new that can say no
{
    void *m = malloc(sizeof(FatCard));
    return m ? new (m) FatCard() : 0;
}
static void unmake(FatCard *c)
{
    if (c) { c->~FatCard(); free(c); }
    if (!g_card) { free(g_reserve); g_reserve = 0; }
}

static uint32_t t_max_cylinders(uint64_t max_bytes)               // a "cylinder" of the table is 1 MB here
{
    uint64_t mb = max_bytes >> 20;
    return mb > FC_MAX_MB ? FC_MAX_MB : (uint32_t)mb;
}

static bool set_paths(Impl &p, CoreFs *fs, CoreIo *io, int unit, const char *folder)
{
    p.fs = fs; p.io = io; p.unit = unit;
    int l = snprintf(p.dir, sizeof(p.dir), "%s", folder);
    while (l > 1 && l < (int)sizeof(p.dir) && p.dir[l - 1] == '/') p.dir[--l] = 0;
    const char *s = folder[0] == '/' ? strchr(folder + 1, '/') : 0;
    int rl = s ? (int)(s - folder) : l;
    if (folder[0] != '/' || l < 2 || l >= (int)sizeof(p.dir) || rl >= (int)sizeof(p.root)) return false;
    memcpy(p.root, folder, rl);
    p.root[rl] = 0;
    p.base_is_root = !p.dir[rl];
    p.remote = !local_root(p.root);
    snprintf(p.work, sizeof(p.work), "%s/trx64/card%d", p.root, unit);
    snprintf(p.swork, sizeof(p.swork), "%s", p.work);
    return true;
}

// Where the scratch file of a share's card lies: the SD card or the USB stick with the most room. False: none.
static bool scratch_medium(CoreFs *fs, char *root, int n, uint64_t *room)
{
    FsEntryShort e[16];
    int k = fs->list_short("/", e, 16);
    *room = 0;
    for (int i = 0; i < k; i++) {
        char t[64];
        uint64_t fr;
        if (snprintf(t, sizeof(t), "/%s", e[i].name) >= (int)sizeof(t) || !local_root(t) || !fs->writable(t) || !fs->free_bytes(t, &fr) || fr <= *room) continue;
        *room = fr;
        snprintf(root, n, "%s", t);
    }
    return *room != 0;
}

// What the machine can write. On the SD card or a stick half of the free space: it is there twice until the card is ejected (the scratch file and the file it went to). On a share the smaller of the two
// places that hold it once each.
static bool backing(CoreFs *fs, const char *folder, uint64_t *out)
{
    uint64_t fr, room;
    char t[64];
    if (!fs->free_bytes(folder, &fr)) return false;
    if (local_root(folder)) fr /= 2;
    else if (scratch_medium(fs, t, sizeof(t), &room) && room < fr) fr = room;
    *out = fr > FC_RESERVE_BYTES ? fr - FC_RESERVE_BYTES : 0;
    return true;
}

// A file can be made in the folder and goes again. A file of a person that has the name by chance is passed over; one that a power cut left here is ours by its content.
static bool probe(CoreFs *fs, const char *dir)
{
    char t[FS_PATH_MAX], b[5];
    for (uint32_t k = 0; k < 100; k++) {
        bool d = false;
        if (snprintf(t, sizeof(t), "%s/trx64-write-test%u.tmp", dir, (unsigned)k) >= (int)sizeof(t)) return false;
        const int h = here(fs, t, &d);
        if (h < 0) return false;
        if (h && (d || fs->load(t, b, 5) != 5 || memcmp(b, "TRX64", 5))) continue;
        const bool ok = fs->save(t, "TRX64", 5);
        return fs->remove(t) && ok;
    }
    return false;
}

// The work folder and the scratch file can be made: the card takes writes, 0. Else what the person is told.
static const char *make_work(Impl &p, const char *keep_in, const char *keep)
{
    static const char *const no = "Card: %s cannot be written: what the machine saves is lost at eject";
    static const char *const off = "Card: %s cannot be written: what the machine saves is lost at eject. Writing is switched on in the host's menu: F8, Network drives";
    static const char *const refused = "Card: %s cannot be written, the server does not allow changes there: what the machine saves is lost at eject";
    static const char *const room = "Card: %s: without an SD card or a USB stick with free space what the machine saves is lost at eject";
    char t[140], sroot[64];
    uint64_t space;
    if (!p.fs->writable(p.dir)) return p.remote ? off : no;                      // a write protected medium; a network drive that is set to read only
    snprintf(t, sizeof(t), "%s/trx64", p.root);
    if (!p.fs->mkdir(t) || !p.fs->mkdir(p.work)) return p.remote ? refused : no;
    p.wbase = work_clean(p.fs, p.work, keep_in && !strcmp(keep_in, p.work) ? keep : 0);
    if (p.wbase == NONE) return no;
    if (p.remote) {
        if (!probe(p.fs, p.work) || !probe(p.fs, p.dir)) return refused;
        if (!scratch_medium(p.fs, sroot, sizeof(sroot), &space)) return room;
        snprintf(t, sizeof(t), "%s/trx64", sroot);
        snprintf(p.swork, sizeof(p.swork), "%s/trx64/card%d", sroot, p.unit);      // not cleaned: a save of that medium that was cut off may lie there
        if (!p.fs->mkdir(t) || !p.fs->mkdir(p.swork)) return room;
    }
    static uint32_t serial;
    snprintf(p.sname, sizeof(p.sname), "scratch%u", (unsigned)(++serial & 7));      // the card that is let go after this mount still has its own
    snprintf(t, sizeof(t), "%s/%s", p.swork, p.sname);
    return p.fs->save(t, "TRX64", 5) ? 0 : p.remote ? room : no;
}

static uint64_t t_offer(CoreFs *fs, const char *folder, uint32_t max_mb, uint64_t at_least)
{
    uint64_t back, max = (uint64_t)max_mb << 20;
    if (!backing(fs, folder, &back)) return max;                  // the mount says why
    if (back < at_least) {
        FatCard *c = make();
        char msg[120];
        if (c && set_paths(c->p, fs, 0, 0, folder) && c->p.scan(msg, sizeof(msg))) back += (uint64_t)c->p.need_clusters(8) * 4096;
        unmake(c);
        if (back < (64u << 20)) back = 64u << 20;                 // the smallest card; what the medium cannot take is marked bad on it
    }
    return back > max ? max : back;
}

// Takes what folderhd_parse_gb of the SDK takes: digits, then "." or "," and digits of which two count; empty is the default.
static bool t_parse_gb(const char *t, uint64_t def, uint64_t *out)
{
    if (!t || !t[0]) { *out = def; return true; }
    uint32_t v = 0, frac = 0;
    bool any = false;
    for (; *t >= '0' && *t <= '9'; t++, any = true) { v = v * 10 + (uint32_t)(*t - '0'); if (v > 1000000) return false; }
    if (*t == '.' || *t == ',') {
        t++;
        for (uint32_t w = 10; *t >= '0' && *t <= '9'; t++, any = true, w /= 10) frac += (uint32_t)(*t - '0') * w;
    }
    if (*t || !any) return false;
    *out = ((uint64_t)v << 30) + ((uint64_t)frac << 30) / 100;
    return true;
}

static CoreFile *t_mount(CoreFs *fs, CoreIo *io, int unit, const char *folder, uint64_t want, uint32_t max_mb, char *msg, int mn)
{
    uint64_t back;
    FatCard *c = make();
    if (!c || !set_paths(c->p, fs, io, unit, folder)) {
        snprintf(msg, mn, c ? "Choose a folder on a medium." : "Not enough memory for this folder.");
        unmake(c);
        return 0;
    }
    Impl &p = c->p;
    if (!backing(fs, folder, &back)) {
        if (root_is(folder, "FTP") || root_is(folder, "Online")) snprintf(msg, mn, "Not from FTP: choose a folder on SD, USB or a network drive (SMB, NFS).");
        else snprintf(msg, mn, "%s does not answer.", p.root + 1);
        unmake(c);
        return 0;
    }
    uint32_t ops = 0;
    if (!journal_replay(fs, p.root, p.work, &ops, msg, mn)) {      // the last card on this medium was cut off while it saved: that is finished first
        unmake(c);
        return 0;
    }
    if (ops) notice("Card: the last save on %s was cut off and has been completed", p.root + 1, 0u);
    const char *const ro = make_work(p, g_card ? g_card->p.swork : 0, g_card ? g_card->p.sname : 0);
    p.host_rw = !ro;
    if (!p.scan(msg, mn) || !p.layout(want, back, msg, mn)) { unmake(c); return 0; }
    // what a save would have to ask for later is taken now
    p.m = (Meta *)malloc(FC_META_SECTORS * sizeof(Meta));
    Host *hq = (Host *)realloc(p.h, (p.nb + FC_CREATED_MAX) * sizeof(Host));
    if (hq) { p.h = hq; p.hcap = p.nb + FC_CREATED_MAX; }
    if (!g_reserve) g_reserve = malloc(FC_SAVE_BYTES);
    if (!p.m || !hq || !g_reserve) {
        snprintf(msg, mn, "Not enough memory for this folder.");
        unmake(c);
        return 0;
    }
    if (p.st.mb > max_mb) {
        snprintf(msg, mn, "This folder needs a card of %u MB, this machine takes %u MB.", (unsigned)p.st.mb, (unsigned)max_mb);
        unmake(c);
        return 0;
    }
    p.st.replayed = ops;
    g_card = c;
    g_want_reset = true;
    g_told_early = false;
    if (ro) notice(ro, p.dir + 1, 0u);
    return c;
}

static bool t_dirty(CoreFile *d) { return static_cast<FatCard *>(d)->p.pending(); }

static bool t_idle(CoreFile *d)
{
    Impl &p = static_cast<FatCard *>(d)->p;
    uint32_t t0 = p.io->now_ms(), dt, bad = p.st.failed;
    bool more;
    do {
        more = fold_step(p, false);
        dt = p.io->now_ms() - t0;
    } while (more && dt < FC_SLICE_MS);
    if (dt > p.st.slice_max_ms) p.st.slice_max_ms = dt;
    if (p.st.failed != bad) {
        if (dt >= 1000) p.retry_at = (p.io->now_ms() + FC_RETRY_SLOW_MS) | 1;
        const bool open = fold_applying(p);
        const uint8_t tell = open && g_refused[0] ? 2 : 1;
        if (tell > p.told_wait) {
            if (tell == 2) notice2("Card: %s: the server does not allow changes there. The save waits in %s and is tried again: do not switch off", g_refused, p.work + 1);
            else if (open) notice2("Card: %s does not take what was saved. It waits in %s and is tried again: do not switch off", p.root + 1, p.work + 1);
            else notice("Card: %s does not take what was saved. It is tried again: do not switch off", p.root + 1, 0u);
            p.told_wait = tell;
        }
    }
    return p.pending();
}

static void t_unmount(CoreFile *d)
{
    if (d == g_card) { g_card = 0; g_want_reset = false; }
    unmake(static_cast<FatCard *>(d));
}

static void t_info(CoreFile *d, FolderHdInfo *o)
{
    Impl &p = static_cast<FatCard *>(d)->p;
    o->host_writable = p.host_rw;
    o->cylinders = p.st.mb;
    o->nodes = p.st.entries;
    o->report = p.report;
}

static const FolderHdApi g_table = { sizeof(FolderHdApi), t_max_cylinders, t_offer, t_parse_gb, t_mount, t_dirty, t_idle, t_unmount, t_info };

}

const FolderHdApi *fatcard_table(void) { return &fc::g_table; }
const FcStats *fatcard_stats(CoreFile *d)
{
    fc::Impl &p = static_cast<fc::FatCard *>(d)->p;
    p.st.meta = p.nm; p.st.runs = p.nr; p.st.scratch_sectors = p.slots;
    return &p.st;
}
const char *fatcard_notice(void)
{
    return fc::g_nout == fc::g_nin ? 0 : fc::g_notice[fc::g_nout++ & 3];
}
bool fatcard_wants_reset(void) { return fc::g_want_reset; }
void fatcard_machine_started(void) { fc::g_want_reset = false; }
bool fatcard_gone(void) { return fc::g_card && fc::g_card->p.gone; }

struct CoreCtx;
class LibLoader;
extern void sec_set_folderhd(const FolderHdApi *api);
void fatcard_bind(CoreCtx *, LibLoader &) { sec_set_folderhd(&fc::g_table); }
