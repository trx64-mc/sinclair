// The fold-back of the folder card: the folder is brought to what the card says.
//   WALK      the card is read from its root as a FAT reader would; every object is matched with the folder's (by first cluster, then by name) and the differences are noted.
//   CHECK     a file the machine changed and that was removed outside, or that is read only, is let go: what the card has under its name is a new object from then on, and the run starts over.
//   MATERIAL  new content is written whole to files of the work folder. Up to here a write of the machine, a full medium or a power cut drops the run: the folder has not been touched.
//   NAMES     a name that is taken in the folder stays with who has it, the machine's version goes beside it ("name~card1.ext").
//   COMMIT    the list of host operations (renames, folders, removals) is written to the journal, then its header.
//   APPLY     the operations are carried out, each noted as done in the header. A power cut here is made good by journal_replay at the next mount.
//   FINISH    the index takes over what the folder holds.
// Nothing is deleted unless the card's own FAT has let go of it: an object that is gone from its folder but whose clusters are neither free nor used by another object is kept.
// The one rule for files of the folder: a file is never written, never replaced and never deleted in its place. It is renamed into the work folder, and only what has there the size and the date of the
// index (prove) is deleted; anything else goes back to its name. A rename only goes to a name that is free, a folder is removed only by a call that refuses one with something in it.
#include "fatcard_impl.h"

namespace fc {

enum { S_WALK, S_PLAN, S_CHECK, S_MAT, S_NAMES, S_COMMIT, S_APPLY, S_FINISH };
enum { N_SEEN = 1, N_NEW = 2, N_CONTENT = 4, N_MOVED = 8, N_BAD = 16, N_DEL = 32, N_SEL = 64 };
enum { J_MKDIR = 1, J_MOVE, J_AWAY, J_PLACE, J_DEL, J_RMDIR, OPH = 13 };          // MOVE, AWAY: into the work folder; AWAY: a file that is deleted later, if it is the one the index knows
static const char J_MAGIC[9] = "TRXCARD2";
enum { SEL_MAX = FC_FOLDER_MAX + 256 };         // a folder that is deleted and made again goes in one journal with all that was in it

struct New {                                   // an object as the card shows it now (the index of Host; new objects behind them)
    uint32_t parent, cname, hname, first, size, date, sig, to;                  // date: of its new file; to: its place in the index after the run
    uint8_t fl; bool dir, none;                                                 // none: it is to be moved and was removed from outside
    bool back, taken, holes, mixed;                                             // told when the save is done. back: what was there was not what the index knows, it is in the folder again; taken: saved beside
};                                                                              // its name; holes: parts were in a file that was removed outside; mixed: unchanged parts were read from the file in the folder
struct Jour {                                  // the journal: in a save, or found at a mount
    CoreFs *fs; const char *root, *work;
    uint8_t *ops; uint32_t len, n, done, off, sum;      // off: where the list lies in the file; sum: its crc
    bool proved;                               // what waits in the work folder for its deletion has been looked at since the last failure
};
struct Fold {
    int st; uint32_t gen, writes0, t0;
    New *n; uint32_t nn, cap;
    uint32_t *q; uint32_t nq, qi, qcap;        // the folders to walk
    uint32_t *chg; uint32_t nchg, chgcap;      // changed objects, parents before children
    uint8_t *claim;                            // one bit per cluster: it belongs to an object
    uint32_t top;                              // the name pool before the walk
    bool unclear, restart; uint32_t bad, left;
    uint32_t sel[SEL_MAX], nsel, i;       // the batch
    CoreFile *out; uint32_t out_size, pos;     // MATERIAL: the file being written, the position in the object
    uint32_t mc, mk;                           // its cluster and that cluster's index
    Jour j; uint32_t ocap, opos;
    uint8_t buf[FC_CHUNK];
};

static uint32_t crc(uint32_t c, const void *d, uint32_t n)
{
    const uint8_t *p = (const uint8_t *)d;
    for (c = ~c; n--; ) { c ^= *p++; for (int k = 0; k < 8; k++) c = c >> 1 ^ (c & 1 ? 0xEDB88320u : 0); }
    return ~c;
}

static bool push(uint32_t *&a, uint32_t &n, uint32_t &cap, uint32_t v)
{
    if (n >= cap) {
        uint32_t *q = (uint32_t *)realloc(a, (cap ? cap * 2 : 256) * 4);
        if (!q) return false;
        a = q; cap = cap ? cap * 2 : 256;
    }
    a[n++] = v;
    return true;
}

static void work_name(const Impl &p, char *o, int n, char kind, uint32_t k) { snprintf(o, n, "%s/%c%u", p.work, kind, (unsigned)(p.wbase + k)); }

// All of a folder, in *e (the caller frees it): the number, -1 when it cannot be read or there is no memory.
static int ls(CoreFs *fs, const char *dir, FsEntryShort **e)
{
    *e = 0;
    for (int cap = FC_FOLDER_MAX + 256;; cap *= 2) {
        FsEntryShort *q = (FsEntryShort *)realloc(*e, (size_t)cap * sizeof(*q));
        if (!q) return -1;
        *e = q;
        int n = fs->list_short(dir, q, cap);
        if (n < cap) return n;
    }
}

static bool numbered(const char *name, const char *kind, uint32_t *no)        // "n12": a name this code gives
{
    const size_t l = strlen(kind);
    char *end;
    if (strncasecmp(name, kind, l) || name[l] < '0' || name[l] > '9') return false;
    *no = (uint32_t)strtoul(name + l, &end, 10);
    return !*end;
}

// Clears the work folder when no save is open: new content that was never committed (n), old versions that had been proven and could not be removed (g), scratch files, the journal. All else stays: an
// "o" is a file of the person that this code cannot vouch for any more.
uint32_t work_clean(CoreFs *fs, const char *work, const char *keep)
{
    uint32_t free_no = 0, v;
    FsEntryShort *e;
    bool old = false;
    const int n = ls(fs, work, &e);
    for (int i = 0; i < n; i++) {
        char p[200];
        snprintf(p, sizeof(p), "%s/%s", work, e[i].name);
        const bool ours = !e[i].dir && (numbered(e[i].name, "n", &v) || numbered(e[i].name, "g", &v) || numbered(e[i].name, "scratch", &v) || !strcasecmp(e[i].name, "journal"));
        if (ours && !(keep && !strcasecmp(e[i].name, keep)) && fs->remove(p)) continue;
        old = old || numbered(e[i].name, "o", &v);
        v = (uint32_t)strtoul(e[i].name + 1, 0, 10);
        if (v >= free_no && v < 0xFFFF0000u) free_no = v + 1;
    }
    free(e);
    if (old) notice("Card: %s holds an older version of a file (o and a number): look at it, then delete it", work + 1, 0u);
    return n < 0 ? (uint32_t)NONE : free_no;
}

// The new content that dropped runs have written goes; what cannot be removed now is tried again before the next run, which uses the same numbers.
static void drop_work(Impl &p)
{
    FsEntryShort *e;
    uint32_t v;
    const int n = ls(p.fs, p.work, &e);
    bool all = n >= 0;
    for (int i = 0; i < n; i++) {
        char t[200];
        snprintf(t, sizeof(t), "%s/%s", p.work, e[i].name);
        if (!e[i].dir && numbered(e[i].name, "n", &v) && v >= p.wbase && !p.fs->remove(t)) all = false;
    }
    free(e);
    if (all) p.nleft = false;
}

void fold_free(Impl &p)
{
    Fold *f = p.f;
    if (!f) return;
    if (f->out) p.fs->close(f->out);
    free(f->n); free(f->q); free(f->chg); free(f->claim); free(f->j.ops); free(f);
    p.f = 0;
    if (!g_reserve) g_reserve = malloc(FC_SAVE_BYTES);
}

// The run is dropped: the folder is as it was, what the machine wrote stays pending.
static bool drop(Impl &p, bool failed, const char *why)
{
    if (failed) {
        p.st.failed++;
        p.retry_at = p.io->now_ms() + FC_RETRY_MS;
        if (p.st.failed <= 40) printf("[card] the write-back waits: %s\n", why);
    } else {
        p.st.aborted++;
    }
    Fold *f = p.f;
    if (f) {
        p.ptop = f->top;
        if (f->out) { p.fs->close(f->out); f->out = 0; }
        if (f->st >= S_MAT) p.nleft = true;
        if (!failed && p.nleft) drop_work(p);                                      // else before the next try: the medium may not answer now, and a journal may name them
    }
    fold_free(p);
    p.wrote = true;
    return false;
}

// ---- WALK --------------------------------------------------------------------------------------------------------------------
static New *add_new(Fold *f)
{
    if (f->nn >= f->cap) {
        New *q = (New *)realloc(f->n, (f->cap + 1024) * sizeof(New));
        if (!q) return 0;
        f->n = q; f->cap += 1024;
    }
    memset(&f->n[f->nn], 0, sizeof(New));
    return &f->n[f->nn++];
}

static bool claim(Impl &p, uint32_t c, uint32_t n)
{
    bool ok = true;
    uint8_t *m = p.f->claim;
    for (; n; ) {
        if (!(c & 7) && n >= 8) { ok = ok && !m[c >> 3]; m[c >> 3] = 0xFF; c += 8; n -= 8; continue; }
        ok = ok && !(m[c >> 3] >> (c & 7) & 1);
        m[c >> 3] |= (uint8_t)(1 << (c & 7));
        c++; n--;
    }
    return ok;
}

// Follows `want` clusters (0: to the end, for a folder) from `first`. False: broken, shared with another object, or it holds a sector the medium did not take.
static bool chain(Impl &p, uint32_t first, uint32_t want, uint32_t bytes, uint32_t after, uint32_t *sig, uint32_t *dirty, uint32_t *count)
{
    uint32_t c = first, n = 0, s = SIG0;
    bool ok = true;
    uint32_t left = bytes ? (bytes - 1) / SEC + 1 : 0xFFFFFFFFu;        // sectors that count
    while (!want || n < want) {
        if (c < 2 || c >= p.limit || n > p.ncl) return false;
        uint32_t e = c, len = 1, nx = 0;
        for (;;) {                                                      // a run of clusters that follow each other
            int bi = e % 128 != 127 ? p.find_base(e) : -1;
            if (bi >= 0 && !p.overlaid(PART_LBA + p.rsv + e / 128)) {   // this FAT sector is the computed one: on to its end or the object's
                uint32_t z = p.b[bi].pos + p.b[bi].cnt - 1, fz = e | 127, hop = (z < fz ? z : fz) - e;
                if (want && n + len + hop > want) hop = want - n - len;
                e += hop; len += hop;
            }
            if (want && n + len >= want) break;
            nx = p.fat(e, &ok);
            if (!ok) return false;
            if (nx != e + 1) break;
            e++; len++;
        }
        ok = claim(p, c, len) && ok;
        s = sig_add(s, c, len);
        uint32_t secs = len * p.spc < left ? len * p.spc : left;
        p.is_dirty(p.cl_lba(c), secs, after, dirty);
        if (p.is_lost(p.cl_lba(c), secs)) ok = false;
        left -= secs;
        n += len;
        if (want && n >= want) break;
        if (nx >= 0x0FFFFFF8u) { if (want) return false; break; }
        c = nx;
    }
    *sig = s;
    *count = n;
    return ok;
}

static bool same_name(const char *a, const char *b)
{
    for (; *a && *b; a++, b++) {
        char x = *a, y = *b;
        if (x >= 'a' && x <= 'z') x -= 32;
        if (y >= 'a' && y <= 'z') y -= 32;
        if (x != y) return false;
    }
    return *a == *b;
}

static bool alive(const Impl &p, uint32_t i) { return !(p.h[i].fl & (H_GONE | H_KEPT)); }

static uint32_t match(Impl &p, uint32_t dir, const char *name, uint32_t first, bool isdir)
{
    Fold *f = p.f;
    if (first) {
        int bi = p.find_base(first);
        if (bi > 0 && p.h[bi].first == first && alive(p, (uint32_t)bi) && !!(p.h[bi].fl & H_DIR) == isdir) return (uint32_t)bi;
        for (uint32_t i = p.nb; i < p.nh; i++) if (p.h[i].first == first && alive(p, i) && !!(p.h[i].fl & H_DIR) == isdir) return i;
        for (uint32_t i = 1; bi < 0 && i < p.nb; i++) if (p.h[i].first == first && alive(p, i) && !!(p.h[i].fl & H_DIR) == isdir) return i;
    }
    if (dir >= p.nh) return NONE;                                       // a new folder holds nothing the host has under that name
    for (int pass = 0; pass < 2; pass++) {
        uint32_t a = pass ? p.nb : (dir < p.nb ? p.b[dir].child : 0), z = pass ? p.nh : (dir < p.nb ? a + p.b[dir].nchild : 0);
        for (uint32_t i = a; i < z; i++) {
            if (p.h[i].parent == dir && alive(p, i) && !!(p.h[i].fl & H_DIR) == isdir && !(f->n[i].fl & N_SEEN) && same_name(p.str(p.h[i].cname), name)) {
                const uint32_t c = p.h[i].first;
                bool ok = true;
                if (c && c != first && (p.fat(c, &ok) || !ok)) continue;    // its clusters are still in use: it was renamed and its new entry comes later, or they have a new owner
                return i;
            }
        }
    }
    return NONE;
}

// One entry of a folder of the card. False: no memory.
static bool take(Impl &p, uint32_t dir, const uint8_t *e, const char *name)
{
    Fold *f = p.f;
    bool isdir = (e[11] & 0x10) != 0;
    uint32_t first = rd16(e + 26) | rd16(e + 20) << 16, size = isdir ? 0 : rd32(e + 28), sig = SIG0, dirty = 0, cnt = 0;
    uint32_t want = (uint32_t)(((uint64_t)size + p.cl_bytes() - 1) / p.cl_bytes());
    bool good = true;
    if (isdir ? first < 2 : (size && first < 2)) good = false;
    uint32_t i = match(p, dir, name, first, isdir);
    if (!isdir && !size) first = 0;                                     // clusters set aside for a file that has no length yet are not its content
    if (i != NONE && (f->n[i].fl & N_SEEN)) { f->unclear = true; return true; }       // two entries for one object: in the middle of a rename
    if (!isdir && good && size) good = chain(p, first, want, size, i == NONE || p.h[i].cgen < p.done_gen ? p.done_gen : p.h[i].cgen, &sig, &dirty, &cnt);
    bool fresh = i == NONE;
    if (fresh) {
        if (!good) { f->unclear = true; f->bad++; return true; }
        i = f->nn;
        if (!add_new(f)) return false;
    }
    New *n = &f->n[i];
    n->fl = (uint8_t)(N_SEEN | (fresh ? N_NEW : 0));
    n->dir = isdir; n->parent = dir; n->first = first; n->size = size; n->sig = sig;
    n->cname = fresh ? NONE : p.h[i].cname;
    if (fresh || strcmp(p.str(n->cname), name)) { n->cname = p.pool_add(name); if (n->cname == NONE) return false; }
    n->hname = fresh || n->cname != p.h[i].cname ? NONE : p.h[i].hname;   // NONE: made from the card's name in the plan
    if (!good) { n->fl |= N_BAD; f->unclear = true; f->bad++; return true; }
    if (!fresh) {
        const Host &h = p.h[i];
        if (h.parent != dir || n->cname != h.cname) n->fl |= N_MOVED;
        if (!isdir && (size != h.size || (size && (sig != h.sig || dirty)))) n->fl |= N_CONTENT;
    }
    if ((n->fl & (N_NEW | N_MOVED | N_CONTENT)) && !push(f->chg, f->nchg, f->chgcap, i)) return false;
    return !isdir || push(f->q, f->nq, f->qcap, i);
}

static bool begin(Impl &p)
{
    free(g_reserve);                                                    // the room of this save (fatcard.h FC_SAVE_BYTES)
    g_reserve = 0;
    Fold *f = p.f = (Fold *)calloc(1, sizeof(Fold));
    if (!f) return false;
    f->top = p.ptop;
    f->writes0 = p.writes;
    f->gen = p.gen++;
    f->claim = (uint8_t *)calloc(p.ncl / 8 + 2, 1);
    f->cap = p.hcap + 256;                                              // all there can be: it does not grow while the machine keeps to FC_CREATED_MAX
    f->n = (New *)calloc(f->cap, sizeof(New));
    f->nn = p.nh;
    p.wrote = false;
    p.st.walks++;
    return f->claim && f->n && push(f->q, f->nq, f->qcap, 0);
}

// One folder of the card. -1: no memory or the medium does not answer; else 0.
static int walk_dir(Impl &p, uint32_t d)
{
    Fold *f = p.f;
    uint32_t c = d ? f->n[d].first : 2, sig, dirty = 0, count = 0, first = c;
    bool bad = !chain(p, c, 0, 0, 0, &sig, &dirty, &count);
    uint16_t u[20 * 13 + 1];
    int need = 0, total = 0;
    uint8_t sum = 0;
    for (uint32_t k = 0, slot = 0; !bad && k < count; k++) {
        for (uint32_t s = 0; s < p.spc; s++) {
            uint8_t sec[SEC];
            if (!p.view(p.cl_lba(c) + s, 1, sec)) return -1;
            for (int i = 0; i < 16; i++, slot++) {
                const uint8_t *e = sec + i * 32;
                if (d && slot < 2) {                                    // "." and "..": a folder that has not been written yet, or is none, is not believed
                    if (memcmp(e, slot ? "..         " : ".          ", 11) || (!slot && (rd16(e + 26) | rd16(e + 20) << 16) != first)) { bad = true; break; }
                    continue;
                }
                if (!e[0]) return 0;
                if (e[0] == 0xE5) { need = 0; total = 0; continue; }
                if ((e[11] & 0x3F) == 0x0F) {
                    static const uint8_t at[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
                    int o = e[0] & 0x1F;
                    if (e[0] & 0x40) { total = need = o; sum = e[13]; }
                    if (!o || o > 20 || o != need || e[13] != sum) { need = total = 0; continue; }
                    for (int j = 0; j < 13; j++) u[(o - 1) * 13 + j] = (uint16_t)rd16(e + at[j]);
                    need--;
                    continue;
                }
                bool lfn = total && !need && sum == sfn_sum(e);
                int ln = total * 13;
                need = total = 0;
                if (e[11] & 0x08) continue;                             // the card's label
                if ((e[11] & 0xC0) || e[0] < 0x21) { bad = true; break; }
                char name[NAME_BUF];
                if (lfn) {
                    int l = 0;
                    while (l < ln && u[l]) l++;
                    if (u16_to_u8(u, l, name, sizeof(name)) <= 0) lfn = false;
                }
                if (!lfn) {
                    int o = 0;
                    for (int j = 0; j < 11; j++) {
                        uint8_t ch = j == 0 && e[0] == 0x05 ? 0xE5 : e[j];
                        if (ch == ' ') continue;
                        if (j >= 8 && o && !memchr(name, '.', o)) name[o++] = '.';
                        bool low = e[12] & (j < 8 ? 0x08 : 0x10);
                        name[o++] = ch < 0x20 || ch > 0x7E ? '_' : (char)(low && ch >= 'A' && ch <= 'Z' ? ch + 32 : ch);
                    }
                    name[o] = 0;
                }
                if (!take(p, d, e, name)) return -1;
            }
            if (bad) break;
        }
        bool ok = true;
        if (!bad && k + 1 < count) c = p.fat(c, &ok);
        if (!ok) return -1;
    }
    if (bad) { f->unclear = true; f->bad++; }
    return 0;
}

// ---- PLAN --------------------------------------------------------------------------------------------------------------------
static bool changed(const Fold *f, uint32_t i) { return (f->n[i].fl & (N_NEW | N_MOVED | N_CONTENT | N_DEL)) && !(f->n[i].fl & N_BAD); }

static bool select(Fold *f, uint32_t i)
{
    if (f->n[i].fl & N_SEL) return true;
    if (f->nsel >= SEL_MAX) return false;
    f->n[i].fl |= N_SEL;
    f->sel[f->nsel++] = i;
    return true;
}

static uint32_t depth(const Impl &p, uint32_t i, bool now)               // now: as the card has it
{
    uint32_t d = 0;
    const Fold *f = p.f;
    while (i && d < 100) { i = i >= p.nh || (now && (f->n[i].fl & N_SEL) && !(f->n[i].fl & N_DEL)) ? f->n[i].parent : p.h[i].parent; d++; }
    return d;
}

static bool plan(Impl &p)
{
    Fold *f = p.f;
    const uint32_t batch = p.remote ? FC_BATCH_NET : FC_BATCH;
    // what is gone from the card: only an object whose first cluster is free again or belongs to somebody else (rule of the head)
    uint32_t dels = 0;
    for (uint32_t i = 1; i < p.nh; i++) {
        if (!alive(p, i) || (f->n[i].fl & N_SEEN)) continue;
        uint32_t c = p.h[i].first;
        bool ok = true;
        bool let_go = !c || (f->claim[c >> 3] >> (c & 7) & 1) || p.fat(c, &ok) == 0;
        if (!ok) return drop(p, true, "the card cannot be read"), false;
        if (!let_go) { f->unclear = true; f->left++; }
        else { f->n[i].fl |= N_DEL; f->n[i].dir = p.h[i].fl & H_DIR; dels++; }
    }
    if (p.lost_meta || p.lost_all) f->unclear = true;
    for (;;) {
        for (uint32_t k = 0; k < f->nchg && f->nsel < batch; k++) if (!(f->n[f->chg[k]].fl & N_BAD)) select(f, f->chg[k]);
        if (!f->nsel) {
            for (uint32_t i = p.nh; i-- > 1 && dels && f->nsel < batch; ) {        // children are behind their folders in the index, but for moved ones
                if (!(f->n[i].fl & N_DEL)) continue;
                bool child = false;
                for (uint32_t j = 1; (p.h[i].fl & H_DIR) && j < p.nh && !child; j++) child = p.h[j].parent == i && !(p.h[j].fl & H_GONE) && !(f->n[j].fl & N_SEL);
                if (!child) select(f, i);
            }
        }
        // a name that is taken by an object which moves or goes: that one goes with this batch; a parent goes before its child
        bool fits = true;
        for (uint32_t k = 0; k < f->nsel && fits; k++) {
            uint32_t i = f->sel[k];
            if (f->n[i].fl & N_DEL) {
                for (uint32_t j = 1; (p.h[i].fl & H_DIR) && j < p.nh && fits; j++) if (p.h[j].parent == i && alive(p, j) && changed(f, j)) fits = select(f, j);
                continue;
            }
            uint32_t d = f->n[i].parent;
            if (d && changed(f, d)) fits = select(f, d);
            for (uint32_t j = 1; j < p.nh && fits && d < p.nh; j++) {
                if (j == i || p.h[j].parent != d || !alive(p, j) || !same_name(p.str(p.h[j].cname), p.str(f->n[i].cname))) continue;
                if (changed(f, j)) fits = select(f, j);
                else if (!(f->n[i].fl & N_BAD)) { f->n[i].fl |= N_BAD; f->unclear = true; f->bad++; }      // the name is still in use: not in this run
            }
        }
        if (!fits && !(f->unclear && dels)) return drop(p, true, "too many objects change places at once"), false;
        for (bool again = true; again; ) {                                       // what is in a folder that is dropped has no place to go to
            again = false;
            for (uint32_t k = 0; k < f->nsel; k++) {
                New &n = f->n[f->sel[k]];
                const uint32_t d = n.parent;
                if ((n.fl & (N_BAD | N_DEL)) || !d || !((f->n[d].fl & N_BAD) || (d >= p.nh && !(f->n[d].fl & N_SEL)))) continue;
                n.fl |= N_BAD; f->unclear = true; f->bad++;
                again = true;
            }
        }
        if (f->unclear) {                                                        // known from the walk or found only now: from a card in doubt nothing is deleted, also not what gives its name to another
            for (uint32_t i = 1; i < f->nn && dels; i++) f->n[i].fl &= (uint8_t)~(N_DEL | N_SEL);
            if (dels) { dels = f->nsel = 0; continue; }
        }
        uint32_t w = 0;
        const uint32_t had = f->nsel;
        for (uint32_t k = 0; k < f->nsel; k++) if (f->n[f->sel[k]].fl & N_BAD) f->n[f->sel[k]].fl &= (uint8_t)~N_SEL; else f->sel[w++] = f->sel[k];
        f->nsel = w;
        if (w || !had) return true;
    }                                                                        // all of this batch were dropped: the next ones
}

// ---- CHECK -------------------------------------------------------------------------------------------------------------------
static void host_name(const char *c, char *o, int n)
{
    int l = 0;
    for (; *c && l < n - 1; c++) o[l++] = (uint8_t)*c < 0x20 || strchr("\"*/:<>?\\|", *c) ? '_' : *c;
    while (l > 0 && (o[l - 1] == ' ' || o[l - 1] == '.')) o[--l] = '_';
    o[l] = 0;
}

static bool beside(char *name, int n, uint32_t k)                       // "game.tap" -> "game~card1.tap"
{
    char t[NAME_BUF];
    const char *dot = strrchr(name, '.');
    int stem = dot && dot != name ? (int)(dot - name) : (int)strlen(name);
    if (stem > 100) stem = 100;
    memcpy(t, name, stem);
    snprintf(t + stem, sizeof(t) - stem, "~card%u%s", (unsigned)k, dot && dot != name ? dot : "");
    return snprintf(name, n, "%s", t) < n;
}

static int listed(CoreFs *fs, const char *path);
static int make_way(CoreFs *fs, const char *root, char *path);

// A free name for `path`: itself, or the next one beside it. 1, 0 none, -1 it cannot be told.
static int free_name(CoreFs *fs, const char *path, char *out, size_t n)
{
    for (uint32_t k = 0; k < 1000; k++) {
        if (snprintf(out, n, "%s", path) >= (int)n) return 0;
        char *s = strrchr(out, '/') + 1;
        if (k && !beside(s, (int)(n - (size_t)(s - out)), k)) return 0;
        const int r = here(fs, out, 0);
        if (r <= 0) return r < 0 ? -1 : 1;
    }
    return 0;
}

// The index lets go of an object: its file stays as it is and is nobody's on the card. What the card has under its name is a new object in the next run.
static void let_go(Impl &p, uint32_t i, uint8_t how) { p.h[i].fl |= how; p.st.kept++; p.f->restart = true; }

// The selected object against the folder as it is now. False: the medium does not say.
static bool check(Impl &p, uint32_t i)
{
    Fold *f = p.f;
    New &n = f->n[i];
    char full[FS_PATH_MAX];
    if (i >= p.nh || !(n.fl & (N_MOVED | N_CONTENT | N_DEL))) return true;
    const Host &h = p.h[i];
    if (!(n.fl & N_DEL) || (h.fl & H_DIR)) {
        uint64_t sz;
        bool dr;
        if (!p.path(i, full, sizeof(full))) return false;
        if (!p.fs->stat(full, &sz, &dr)) {
            if (listed(p.fs, full)) return false;
            if (n.fl & N_CONTENT) let_go(p, i, H_GONE | H_OUT);         // what the machine did not write of it is lost
            else n.none = true;                                         // there is nothing to move, a folder is made anew
            return true;
        }
    }
    if ((n.fl & (N_CONTENT | N_DEL)) && (h.fl & H_RO)) {
        if (n.fl & N_DEL) notice("Card: %s is read only and stays in the folder", p.str(h.hname), 0u);
        let_go(p, i, H_KEPT);
        return true;
    }
    if (!(n.fl & N_DEL) || !(h.fl & H_DIR)) return true;
    // a folder goes only when nothing is in it that the card does not know
    FsEntryShort *e;
    const int cnt = ls(p.fs, full, &e);
    int at = 0, foreign = -1;
    for (uint32_t j = 1; j < p.nh && cnt > 0; j++) {                    // both are in the order of the folder, so the next name is nearly always the next entry
        if (p.h[j].parent != i || !(f->n[j].fl & N_SEL) || (p.h[j].fl & H_KEPT)) continue;
        for (int k = 0; k < cnt; k++, at++) {
            if (at >= cnt) at = 0;
            if (!strncmp(p.str(p.h[j].hname), e[at].name, sizeof(e[at].name) - 1)) { e[at++].name[0] = 0; break; }
        }
    }
    for (int k = 0; k < cnt && foreign < 0; k++) if (e[k].name[0] && !is_junk(e[k].name)) foreign = k;
    free(e);
    if (foreign >= 0) {
        notice("Card: %s was changed outside and stays in the folder", p.str(h.hname), 0u);
        let_go(p, i, H_KEPT);
    }
    return cnt >= 0;
}

// The name in the folder: a free one, also when it is one of ours that leaves it in this batch.
static bool name_it(Impl &p, uint32_t i)
{
    Fold *f = p.f;
    New &n = f->n[i];
    char dir[FS_PATH_MAX], name[NAME_BUF], full[FS_PATH_MAX];
    if (n.fl & N_DEL) return true;
    if (!(n.fl & (N_NEW | N_MOVED))) { n.hname = p.h[i].hname; return true; }
    host_name(p.str(n.cname), name, sizeof(name));
    uint32_t par = n.parent;
    if (par < p.nh && p.path(par, dir, sizeof(dir))) {
        char base[NAME_BUF];
        snprintf(base, sizeof(base), "%s", name);
        for (uint32_t k = 1; k < 100; k++) {
            uint64_t sz;
            bool dr, taken = n.holes && k == 1;                         // a file with holes does not get the name of the whole one
            if (!taken) {
                if (snprintf(full, sizeof(full), "%s/%s", dir, name) >= (int)sizeof(full)) return false;
                taken = p.fs->stat(full, &sz, &dr);
                for (uint32_t j = 1; taken && j < p.nh; j++) {
                    if (p.h[j].parent == par && !(p.h[j].fl & (H_GONE | H_KEPT)) && (f->n[j].fl & N_SEL) && (f->n[j].fl & (N_MOVED | N_DEL)) && same_name(p.str(p.h[j].hname), name)) taken = false;
                }
                if (p.base_is_root && !par && same_name(name, "trx64")) taken = true;
            }
            if (!taken) break;
            snprintf(name, sizeof(name), "%s", base);
            if (!beside(name, sizeof(name), k)) return false;
        }
        n.taken = strcmp(name, base) != 0;
    }
    n.hname = !strcmp(name, p.str(n.cname)) ? n.cname : p.pool_add(name);
    return n.hname != NONE;
}

// ---- MATERIAL ----------------------------------------------------------------------------------------------------------------
static bool emit(Impl &p, uint32_t k, const void *d, uint32_t n)
{
    Fold *f = p.f;
    char t[140];
    work_name(p, t, sizeof(t), 'n', k);
    if (!f->out) {
        if (!p.fs->save(t, d, n)) return false;
        f->out = p.fs->open(t, true);
        f->out_size = n;
        return f->out && f->out->writable();
    }
    if (!f->out->write(f->out_size, d, n)) return false;
    f->out_size += n;
    return true;
}

// A chunk of the object's content. 1 more, 0 done, -1 failed.
static int material(Impl &p, uint32_t k)
{
    Fold *f = p.f;
    uint32_t i = f->sel[k];
    New &n = f->n[i];
    if (n.dir || !(n.fl & (N_NEW | N_CONTENT))) return 0;
    if (f->pos == 0) { f->mc = n.first; f->mk = 0; }
    if (f->pos < n.size) {
        bool ok = true;
        uint32_t at = f->pos / p.cl_bytes();
        for (; f->mk < at; f->mk++) f->mc = p.fat(f->mc, &ok);
        if (!ok || f->mc < 2 || f->mc >= p.limit) return -1;
        uint32_t in = f->pos % p.cl_bytes(), len = p.cl_bytes() - in, lba = p.cl_lba(f->mc) + in / SEC;
        if (len > FC_CHUNK) len = FC_CHUNK;
        if (len > n.size - f->pos) len = n.size - f->pos;
        uint32_t secs = (len + SEC - 1) / SEC;
        // a sector that comes from another object's file, or from another place of this one: that file is about to change, so the sector moves to the scratch file
        for (uint32_t s = 0; s < secs; s++) {
            if (p.overlaid(lba + s)) continue;
            int bi = p.find_base(f->mc);
            if (bi < 0 || (p.b[bi].attr & 0x10)) continue;
            if (p.h[bi].fl & H_OUT) n.holes = true; else n.mixed = true;
            if (bi == (int)i && f->mc - p.b[bi].pos == at) continue;
            uint8_t sec[SEC];
            if (!p.view(lba + s, 1, sec) || !p.put_scratch(lba + s, sec, p.done_gen)) return -1;
        }
        if (!p.view(lba, secs, f->buf) || !emit(p, k, f->buf, len)) return -1;
        f->pos += len;
        return 1;
    }
    if (!f->out && !emit(p, k, "", 0)) return -1;                    // an empty file
    bool ok = f->out->sync();
    p.fs->close(f->out);
    f->out = 0;
    f->pos = 0;
    return ok ? 0 : -1;
}

static bool has_body(const New &n) { return !n.dir && !(n.fl & N_DEL) && (n.fl & (N_NEW | N_CONTENT)); }

// The dates the medium gave the new files: a rename keeps them, so they are what the index and the next save expect. False: a file is not there as it was written.
static bool dates(Impl &p)
{
    Fold *f = p.f;
    FsEntryShort *e;
    uint32_t want = 0, v;
    for (uint32_t k = 0; k < f->nsel; k++) want += has_body(f->n[f->sel[k]]);
    if (!want) return true;
    const int n = ls(p.fs, p.work, &e);
    for (int x = 0; x < n; x++) {
        if (e[x].dir || !numbered(e[x].name, "n", &v) || v < p.wbase || v - p.wbase >= f->nsel) continue;
        New &m = f->n[f->sel[v - p.wbase]];
        if (!has_body(m) || e[x].size != m.size) continue;
        m.date = (uint32_t)e[x].fdate << 16 | e[x].ftime;
        want--;
    }
    free(e);
    return !want;
}

// ---- the journal -------------------------------------------------------------------------------------------------------------
// Header (512 bytes): magic, u32 operations, length, crc of the list, crc of the first 20 bytes and the last word, done, where the list is. The list: type, two u16 lengths, the size and the date the
// file must have (AWAY), two paths below the medium's root. A new list (a name was taken meanwhile) goes behind the old one, then the header changes to it: one sector, so one of the two is always whole.
static bool op(Impl &p, int type, const char *a, const char *b, uint32_t size = 0, uint32_t date = 0)
{
    Fold *f = p.f;
    Jour &j = f->j;
    uint32_t r = (uint32_t)strlen(p.root), la = (uint32_t)strlen(a) - r, lb = b ? (uint32_t)strlen(b) - r : 0, need = j.len + OPH + la + lb;
    if (need > f->ocap) {
        const uint32_t nc = need + need / 4 + 1024;
        uint8_t *q = (uint8_t *)realloc(j.ops, nc);
        if (!q) return false;
        j.ops = q; f->ocap = nc;
    }
    uint8_t *o = j.ops + j.len;
    o[0] = (uint8_t)type;
    wr16(o + 1, la); wr16(o + 3, lb); wr32(o + 5, size); wr32(o + 9, date);
    memcpy(o + OPH, a + r, la);
    if (b) memcpy(o + OPH + la, b + r, lb);
    j.len = need;
    j.n++;
    return true;
}
static uint32_t op_len(const uint8_t *o) { return OPH + rd16(o + 1) + rd16(o + 3); }

static bool moves(const Fold *f, uint32_t i) { return (f->n[i].fl & (N_SEL | N_DEL)) == N_SEL; }      // its place after the batch is in n, not in the index
static bool new_path(Impl &p, uint32_t i, char *out, int n)
{
    uint32_t chain[64];
    int d = 0;
    Fold *f = p.f;
    while (i) {
        if (d == 64) return false;
        chain[d++] = i;
        i = moves(f, i) ? f->n[i].parent : p.h[i].parent;
    }
    int l = snprintf(out, n, "%s", p.dir);
    while (d-- && l < n) l += snprintf(out + l, n - l, "/%s", p.str(moves(f, chain[d]) ? f->n[chain[d]].hname : p.h[chain[d]].hname));
    return l < n;
}

// The order of the batch by depth, in `q`: the numbers of the work files are positions in sel, so sel itself stays.
static void sort_sel(Impl &p, bool now, bool down)
{
    Fold *f = p.f;
    uint32_t at[102] = { 0 };
    for (int pass = 0; pass < 2; pass++) {
        for (uint32_t a = 0; a < f->nsel; a++) {
            const uint32_t d = depth(p, f->sel[a], now), k = down ? 100 - d : d;
            if (pass) f->q[at[k]++] = a; else at[k + 1]++;
        }
        for (int k = 0; k < 101 && !pass; k++) at[k + 1] += at[k];
    }
}

static uint32_t head_crc(const uint8_t *h) { return crc(crc(0, h, 20), h + 28, 4); }
static void header(const Jour &j, uint8_t *h)
{
    memset(h, 0, SEC);
    memcpy(h, J_MAGIC, 8);
    wr32(h + 8, j.n); wr32(h + 12, j.len); wr32(h + 16, j.sum); wr32(h + 24, j.done); wr32(h + 28, j.off);
    wr32(h + 20, head_crc(h));
}

static bool jwrite(Jour &j)                                                // the list behind what the journal holds, then the header that says where it is
{
    char t[140];
    uint8_t h[SEC];
    snprintf(t, sizeof(t), "%s/journal", j.work);
    CoreFile *o = j.fs->open(t, true);
    const uint32_t was = j.off, sum = j.sum;
    if (o) j.off = (uint32_t)o->size();
    j.sum = crc(0, j.ops, j.len);
    header(j, h);
    const bool ok = o && o->writable() && o->write(j.off, j.ops, j.len) && o->sync() && o->write(0, h, SEC) && o->sync();
    if (o) j.fs->close(o);
    if (!ok) { j.off = was; j.sum = sum; }
    return ok;
}

// A file that goes leaves by the work folder; a folder is removed where it is (its content has left by then), unless something else takes its name.
static bool goes_away(const Impl &p, uint32_t i)
{
    const Fold *f = p.f;
    if (!(p.h[i].fl & H_DIR)) return true;
    for (uint32_t k = 0; k < f->nsel; k++) {
        const New &n = f->n[f->sel[k]];
        if (!(n.fl & N_DEL) && n.parent == p.h[i].parent && same_name(p.str(n.hname), p.str(p.h[i].hname))) return true;
    }
    return false;
}

static bool commit(Impl &p)
{
    Fold *f = p.f;
    char a[FS_PATH_MAX], b[FS_PATH_MAX];
    if (f->qcap < SEL_MAX) {
        uint32_t *q = (uint32_t *)realloc(f->q, sizeof(f->sel));
        if (!q) return false;
        f->q = q; f->qcap = SEL_MAX;
    }
    bool ok = true;
    sort_sel(p, false, true);
    for (uint32_t x = 0; x < f->nsel && ok; x++) {                         // away: the deepest first, so every old path still holds
        uint32_t k = f->q[x], i = f->sel[k], fl = f->n[i].fl;
        if (i >= p.nh || f->n[i].none || !(fl & (N_DEL | N_MOVED | N_CONTENT)) || ((fl & N_DEL) && !goes_away(p, i))) continue;
        work_name(p, b, sizeof(b), 'o', k);
        const bool goes = !(p.h[i].fl & H_DIR) && (fl & (N_DEL | N_CONTENT));
        ok = p.path(i, a, sizeof(a)) && op(p, goes ? J_AWAY : J_MOVE, a, b, p.h[i].size, p.h[i].date);
    }
    sort_sel(p, true, false);
    for (uint32_t x = 0; x < f->nsel && ok; x++) {                         // into place: a folder before what is in it
        uint32_t k = f->q[x], i = f->sel[k], fl = f->n[i].fl;
        if (fl & N_DEL) continue;
        ok = new_path(p, i, b, sizeof(b));
        if (!ok) break;
        if (((fl & N_NEW) || f->n[i].none) && f->n[i].dir) { ok = op(p, J_MKDIR, b, 0); continue; }
        const bool body = has_body(f->n[i]);
        if (!body && (!(fl & N_MOVED) || f->n[i].none)) continue;
        work_name(p, a, sizeof(a), body ? 'n' : 'o', k);
        ok = op(p, J_PLACE, a, b);
    }
    sort_sel(p, false, true);
    for (uint32_t x = 0; x < f->nsel && ok; x++) {                         // last of all the old versions and what the machine deleted
        uint32_t k = f->q[x], i = f->sel[k], fl = f->n[i].fl;
        if (i >= p.nh || f->n[i].none || !(fl & (N_DEL | N_CONTENT))) continue;
        work_name(p, a, sizeof(a), 'o', k);
        if (!(p.h[i].fl & H_DIR)) ok = op(p, J_DEL, a, 0);
        else ok = new_path(p, i, b, sizeof(b)) && (goes_away(p, i) ? op(p, J_RMDIR, a, b) : op(p, J_RMDIR, b, 0));
    }
    if (!ok) return false;
    uint8_t h[SEC];
    char j[140];
    snprintf(j, sizeof(j), "%s/journal", p.work);
    memset(h, 0, SEC);
    if (!p.fs->save(j, h, SEC)) return false;
    p.jbad = true;                                                         // from here a failure leaves a journal that is whole or not
    f->j.fs = p.fs; f->j.root = p.root; f->j.work = p.work;
    ok = jwrite(f->j);
    p.jbad = !ok;
    return ok;
}

// Is there an object at `path`: 1 yes, 0 no, -1 it cannot be told. On a share a stat that fails may be a server that was late: only a listing without the name says no. Taking "late" for "not there"
// would skip a step of the journal, or rename over a file (an NFS rename replaces without a word).
int here(CoreFs *fs, const char *path, bool *dir)
{
    uint64_t sz;
    bool d;
    if (fs->stat(path, &sz, &d)) { if (dir) *dir = d; return 1; }
    if (local_root(path)) return 0;
    return listed(fs, path);
}

// For a path whose stat failed: 0 a folder on the way to it was read and does not have it, -1 it is there or it cannot be told.
static int listed(CoreFs *fs, const char *path)
{
    uint64_t sz;
    bool d;
    char t[FS_PATH_MAX + 64], up[FS_PATH_MAX + 64];                        // the object looked for, first `path` itself, and the folder it is in
    if (snprintf(t, sizeof(t), "%s", path) >= (int)sizeof(t)) return -1;
    memcpy(up, t, sizeof(up));
    up[strcspn(t + 1, "/") + 1] = 0;                                       // the medium. The board's printf has no %.*s
    if (!fs->free_bytes(up, &sz)) return -1;                               // the medium does not answer: not one wait for each folder on the way up
    for (bool self = true;; self = false) {
        const char *s = strrchr(t, '/');
        if (!s || s == t) return -1;
        memcpy(up, t, (size_t)(s - t)); up[s - t] = 0;
        FsEntryShort *e;
        const int n = ls(fs, up, &e);
        int r = 0;
        for (int k = 0; k < n && !r; k++) if (e[k].cut ? !strncasecmp(e[k].name, s + 1, sizeof(e[k].name) - 1) : same_name(e[k].name, s + 1)) r = self || e[k].dir ? -1 : 1;
        free(e);
        if (r) return r < 0 ? -1 : 0;                                      // 1: a file is where the folder was
        if (n >= 0) return fs->why()[0] || fs->stat(t, &sz, &d) ? -1 : 0;  // a list that ends early; a name the list does not show (".x", hidden), and the server answers now
        if (fs->stat(up, &sz, &d)) return d ? -1 : 0;
        memcpy(t, up, sizeof(t));                                          // the folder is not there either, or does not answer: is it in its own?
    }
}

// ---- the operations of the journal, in a save (p) and at a mount (p null) -----------------------------------------------------
char g_refused[FS_PATH_MAX + 64];
static char g_asked[FS_PATH_MAX + 64];                                     // the path of the last change the medium was asked for
static bool moved(CoreFs *fs, const char *a, const char *b, const char *say) { snprintf(g_asked, sizeof(g_asked), "%s", say); return fs->rename(a, b); }

static void op_paths(const Jour &j, const uint8_t *o, char *a, char *b)
{
    const uint32_t la = rd16(o + 1), lb = rd16(o + 3), rl = (uint32_t)strlen(j.root);
    memcpy(a, j.root, rl); memcpy(a + rl, o + OPH, la); a[rl + la] = 0;
    memcpy(b, j.root, rl); memcpy(b + rl, o + OPH + la, lb); b[rl + lb] = 0;
}

static New *of_number(Impl *p, const char *path)                           // the object of ".../o12"
{
    uint32_t v;
    return p && !strncmp(path, p->work, strlen(p->work)) && numbered(strrchr(path, '/') + 1, "o", &v) && v >= p->wbase && v - p->wbase < p->f->nsel ? &p->f->n[p->f->sel[v - p->wbase]] : 0;
}

// Each file that waits in the work folder for its deletion against what the index knew of it: another size or date, or a folder: somebody changed it since. It goes back to its name.
static bool prove(Jour &j, Impl *p)
{
    char a[FS_PATH_MAX + 64], b[FS_PATH_MAX + 64], t[FS_PATH_MAX + 64];
    const uint8_t *o = j.ops;
    uint32_t i = 0;
    while (i < j.n && o[0] != J_AWAY) { o += op_len(o); i++; }
    if (i == j.n) return true;
    FsEntryShort *e;
    int n = ls(j.fs, j.work, &e);
    bool ok = n >= 0 && !j.fs->why()[0];
    struct By { static int name(const void *x, const void *y) { return strcasecmp(((const FsEntryShort *)x)->name, ((const FsEntryShort *)y)->name); } };
    if (ok) qsort(e, (size_t)n, sizeof(*e), By::name);
    for (; ok && i < j.n; o += op_len(o), i++) {
        if (o[0] != J_AWAY) continue;
        op_paths(j, o, a, b);
        FsEntryShort key;
        snprintf(key.name, sizeof(key.name), "%s", strrchr(b, '/') + 1);
        const FsEntryShort *x = (const FsEntryShort *)bsearch(&key, e, (size_t)n, sizeof(*e), By::name);
        if (!x) continue;                                                  // deleted already, back already, or it was not there
        bool same = true;
        if (x->dir || x->size != rd32(o + 5) || ((uint32_t)x->fdate << 16 | x->ftime) != rd32(o + 9) || (x->attr & FS_ATTR_RDONLY)) {
            same = false;
        }
        if (same) continue;
        ok = free_name(j.fs, a, t, sizeof(t)) > 0 && make_way(j.fs, j.root, t) > 0 && moved(j.fs, b, t, t);
        if (!ok) break;
        New *m = of_number(p, b);
        if (m) m->back = true; else notice("Card: %s was changed outside and stays in the folder", strrchr(t, '/') + 1, 0u);
    }
    free(e);
    return ok;
}

// The rest of the journal with `was` (and what is in it) under a free name beside it: somebody has the name now. The journal on the medium changes first, so a power cut goes on with the same names.
static bool rename_rest(Jour &j, uint32_t at, const char *was, Impl *p)
{
    char nw[FS_PATH_MAX + 64];
    if (free_name(j.fs, was, nw, sizeof(nw)) <= 0) return false;
    const uint32_t rl = (uint32_t)strlen(j.root), wl = (uint32_t)strlen(was) - rl, nl = (uint32_t)strlen(nw) - rl;
    const uint32_t name = p ? p->pool_add(strrchr(nw, '/') + 1) : 0;
    uint32_t paths = 0;
    for (const uint8_t *o = j.ops + at; o < j.ops + j.len; o += op_len(o)) paths += 2;
    uint8_t *q = name == NONE ? 0 : (uint8_t *)malloc(j.len + paths * nl);
    if (!q) return false;
    memcpy(q, j.ops, at);
    uint32_t w = at;
    for (const uint8_t *o = j.ops + at; o < j.ops + j.len; o += op_len(o)) {
        uint8_t *d = q + w;
        const uint8_t *s = o + OPH;
        memcpy(d, o, OPH);
        w += OPH;
        for (int k = 0; k < 2; k++) {
            const uint32_t l = rd16(o + 1 + 2 * k);
            const bool hit = l >= wl && !memcmp(s, was + rl, wl) && (l == wl || s[wl] == '/');
            const uint32_t skip = hit ? wl : 0, add = hit ? nl : 0;
            memcpy(q + w, nw + rl, add);
            memcpy(q + w + add, s + skip, l - skip);
            wr16(d + 1 + 2 * k, l - skip + add);
            w += l - skip + add;
            s += l;
        }
    }
    uint8_t *const ops = j.ops;
    const uint32_t len = j.len;
    j.ops = q; j.len = w;
    const bool ok = jwrite(j);
    if (!ok) { j.ops = ops; j.len = len; free(q); return false; }
    free(ops);
    if (!p) { notice("Card: the name was taken in the folder; the machine's version is %s", strrchr(nw, '/') + 1, 0u); return true; }
    Fold *f = p->f;
    f->ocap = 0;
    char t[FS_PATH_MAX];
    for (uint32_t i = 1; i < f->nn; i++) {                                 // the index gets the name with the batch
        if (!moves(f, i) && (i >= p->nh || !alive(*p, i) || !(f->n[i].fl & N_SEEN) || (f->n[i].fl & N_DEL))) continue;
        if (!new_path(*p, i, t, sizeof(t)) || strcmp(t, was)) continue;
        f->n[i].taken = select(f, i);
        f->n[i].hname = name;
        break;
    }
    return true;
}

// The folders on the way to `path`: one that was removed outside is made again. 1, 0 it failed, -1 `path` ends now at a file that is where a folder has to be.
static int make_way(CoreFs *fs, const char *root, char *path)
{
    char *s = strrchr(path, '/');
    bool d = false;
    *s = 0;
    int r = here(fs, path, &d);
    *s = '/';
    if (r > 0 && d) return 1;
    for (char *q = path + strlen(root) + 1; (q = strchr(q, '/')); q++) {
        *q = 0;
        d = false;
        r = here(fs, path, &d);
        if (r > 0 && !d) return -1;
        if (!r) { snprintf(g_asked, sizeof(g_asked), "%s", path); r = fs->mkdir(path); }
        *q = '/';
        if (r <= 0) return 0;
    }
    return 1;
}

// One operation; every one can be done again when it was cut off before it was noted as done. 1 done, 0 not (it is tried again), -1 the list has changed: once more.
static int apply_at(Jour &j, uint32_t at, Impl *p)
{
    CoreFs *fs = j.fs;
    const uint8_t *o = j.ops + at;
    const int type = o[0];
    char a[FS_PATH_MAX + 64], b[FS_PATH_MAX + 64];
    const uint32_t rl = (uint32_t)strlen(j.root);
    if (rl + rd16(o + 1) >= FS_PATH_MAX || rl + rd16(o + 3) >= FS_PATH_MAX) return 0;
    op_paths(j, o, a, b);
    bool dir = false;
    const int ha = here(fs, a, &dir);
    if (ha < 0) return 0;                                                  // tried again later
    if (type == J_MOVE || type == J_AWAY) {
        const int hb = here(fs, b, 0);
        if (hb) return hb > 0;                                             // done already
        if (!ha) return !listed(fs, a) && !listed(fs, b);                  // removed outside; a look that failed once is not taken for that
        return moved(fs, a, b, a);
    }
    if (!j.proved && !prove(j, p)) return 0;
    j.proved = true;
    if (type == J_MKDIR || type == J_PLACE) {
        char *const to = type == J_MKDIR ? a : b;
        const int hb = type == J_MKDIR ? ha : here(fs, b, 0);
        if (hb < 0) return 0;
        if (type == J_MKDIR && hb && dir) return 1;
        if (type == J_PLACE && !ha) return hb || (!listed(fs, a) && !listed(fs, b));      // done already; neither: it was in place, and somebody has removed it since
        if (hb) return rename_rest(j, at, to, p) ? -1 : 0;                 // somebody has the name: he keeps it
        const int way = make_way(fs, j.root, to);
        if (way <= 0) return way && rename_rest(j, at, to, p) ? -1 : 0;
        if (type == J_PLACE) return moved(fs, a, b, b);
        snprintf(g_asked, sizeof(g_asked), "%s", a);
        return fs->mkdir(a);
    }
    if (type == J_DEL) {
        if (!ha) return !listed(fs, a);
        if (fs->remove(a)) return 1;                                       // proven above
        // what cannot be removed though the medium answers stays: the new version is in place. "g": the next mount may delete it. A medium that has gone or is write protected shows when the step is noted
        snprintf(b, sizeof(b), "%s", a);
        strrchr(b, '/')[1] = 'g';
        return fs->rename(a, b) || here(fs, a, 0) >= 0;
    }
    if (type != J_RMDIR) return 0;
    New *m = of_number(p, a);
    for (uint32_t k = 0; p && !m && k < p->f->nsel; k++) {                 // a folder that is removed where it is
        char t[FS_PATH_MAX];
        const uint32_t i = p->f->sel[k];
        if (i < p->nh && (p->f->n[i].fl & N_DEL) && (p->h[i].fl & H_DIR) && new_path(*p, i, t, sizeof(t)) && !strcmp(t, a)) m = &p->f->n[i];
    }
    if (m) m->back = false;
    if (!ha) return !listed(fs, a);
    if (dir && fs->remove(a)) return 1;                                    // it was empty, or the medium would have refused
    if (here(fs, a, 0) < 0) return 0;
    char t[FS_PATH_MAX + 64];
    if (b[rl] && free_name(fs, b, t, sizeof(t)) > 0 && make_way(fs, j.root, t) > 0) fs->rename(a, t);      // files that are not on the card (hidden, ".DS_Store"): out of the work folder again
    if (m) m->back = true; else notice("Card: %s holds files that are not on the card and stays", b[rl] ? b + 1 : a + 1, 0u);
    return 1;
}

static bool mark_done(Jour &j)
{
    char t[140];
    uint8_t h[SEC];
    snprintf(t, sizeof(t), "%s/journal", j.work);
    CoreFile *o = j.fs->open(t, true);
    j.done++;
    header(j, h);
    bool ok = o && o->writable() && o->write(0, h, SEC) && o->sync();
    if (o) j.fs->close(o);
    if (!ok) j.done--;
    return ok;
}

static bool apply(Jour &j, uint32_t at, Impl *p)
{
    g_refused[0] = g_asked[0] = 0;
    int r = -1;
    for (int k = 0; k < 70 && r < 0; k++) r = apply_at(j, at, p);
    if (r > 0) {
        if (mark_done(j)) return true;
    } else if (g_asked[0] && !local_root(j.root) && here(j.fs, g_asked, 0) >= 0) {
        snprintf(g_refused, sizeof(g_refused), "%s", g_asked + 1);
    }
    j.proved = false;                                                      // hours may pass until the next try
    return false;
}

bool journal_replay(CoreFs *fs, const char *root, const char *work, uint32_t *count, char *msg, int mn)
{
    char j[140];
    uint8_t h[SEC];
    *count = 0;
    snprintf(j, sizeof(j), "%s/journal", work);
    static const char *const cannot = "An earlier save on %s cannot be finished: is it write protected or full? The files are in %s";
    static const char *const unread = "An earlier save on %s cannot be read now: mount again. Do not delete anything in %s";
    CoreFile *f = fs->open(j, false);
    if (!f && !listed(fs, j)) return true;
    if (!f) { snprintf(msg, mn, cannot, root + 1, work + 1); return false; }             // it is there: what it names must not be cleaned away
    const bool full = f->size() >= SEC, read = full && f->read(0, h, SEC);
    bool zero = true;
    for (int i = 0; read && i < SEC; i++) zero = zero && !h[i];
    bool ok = read && !memcmp(h, J_MAGIC, 8) && rd32(h + 20) == head_crc(h);
    uint32_t n = ok ? rd32(h + 8) : 0, len = ok ? rd32(h + 12) : 0, done = ok ? rd32(h + 24) : 0, off = ok ? rd32(h + 28) : 0;
    const bool nothing = !full || (read && zero) || (ok && done == n);     // never committed, or carried out; all else may name the only copy of a file
    const bool open_ops = !nothing && ok && done < n && off >= SEC && f->size() >= off + (uint64_t)len;
    uint8_t *ops = open_ops ? (uint8_t *)malloc(len + 1) : 0;
    const bool got = ops && f->read(off, ops, len);
    ok = got && crc(0, ops, len) == rd32(h + 16);
    fs->close(f);
    if (open_ops && !ops) { snprintf(msg, mn, "Not enough memory for this folder."); return false; }
    if (!nothing && !ok) {
        if ((full && !read) || (ops && !got)) snprintf(msg, mn, unread, root + 1, work + 1);      // before the list is called damaged: it was not read
        else snprintf(msg, mn, "An earlier save on %s is not complete and its list is damaged. Copy everything out of %s, then delete that folder", root + 1, work + 1);
        free(ops);
        return false;
    }
    if (!ops) return true;                                                 // never committed, or carried out: nothing to do
    Jour jr = { fs, root, work, ops, len, n, done, off, rd32(h + 16), false };
    uint32_t at = 0;
    for (uint32_t i = 0; ok && i < n && at + OPH <= jr.len; i++) {
        if (i >= done) {
            ok = apply(jr, at, 0);
            if (ok) ++*count;
        }
        at += op_len(jr.ops + at);
    }
    free(jr.ops);
    if (!ok && g_refused[0]) {
        char at[48];
        fs_short_name(at, sizeof(at), g_refused);
        snprintf(msg, mn, "An earlier save waits at %s: the server does not allow changes there. The files are in %s", at, work + 1);
    } else if (!ok) {
        snprintf(msg, mn, cannot, root + 1, work + 1);
    }
    return ok;
}

// ---- APPLY, FINISH -----------------------------------------------------------------------------------------------------------
static bool apply_next(Impl &p)
{
    Fold *f = p.f;
    p.close_files();
    if (!apply(f->j, f->opos, &p)) return false;
    f->opos += op_len(f->j.ops + f->opos);
    return true;
}

static void tell(const Impl &p, uint32_t i, const New &n)                  // once, when it is so
{
    if (n.back && (n.fl & (N_DEL | N_MOVED))) notice(p.h[i].fl & H_DIR ? "Card: %s holds files that are not on the card and stays" : "Card: %s was changed outside and stays in the folder", p.str(p.h[i].hname), 0u);
    if (n.fl & N_DEL) return;
    if (n.holes) notice("Card: a file was removed outside while the machine used it: parts of %s are missing (zeros)", p.str(n.hname), 0u);
    else if (n.taken) notice(!n.back ? "Card: the name was taken in the folder; the machine's version is %s" : n.mixed ? "Card: a file was changed outside; the machine's version is %s, it may hold parts of both" :
                             "Card: a file was changed outside; the machine's version is %s", p.str(n.hname), 0u);
}

static void finish(Impl &p)
{
    Fold *f = p.f;
    // the names that are taken over move down behind the pool's old end, in the order they lie in; the others are given back
    uint32_t top = f->top;
    for (uint32_t cur = f->top;;) {
        uint32_t lo = NONE;
        for (uint32_t k = 0; k < f->nsel; k++) {
            const New &n = f->n[f->sel[k]];
            if (n.fl & N_DEL) continue;
            if (n.cname >= cur && n.cname < lo) lo = n.cname;
            if (n.hname >= cur && n.hname < lo) lo = n.hname;
        }
        if (lo == NONE) break;
        uint32_t len = (uint32_t)strlen(p.pool + lo) + 1;
        memmove(p.pool + top, p.pool + lo, len);
        for (uint32_t k = 0; k < f->nsel; k++) {
            New &n = f->n[f->sel[k]];
            if (n.fl & N_DEL) continue;
            if (n.cname == lo) n.cname = top;
            if (n.hname == lo) n.hname = top;
        }
        top += len;
        cur = lo + len;
    }
    p.ptop = top;
    const uint32_t old = p.nh;
    for (uint32_t i = 0; i < old; i++) f->n[i].to = i;
    sort_sel(p, true, false);
    for (uint32_t x = 0; x < f->nsel; x++) {                               // folders before what is in them
        uint32_t i = f->sel[f->q[x]];
        New &n = f->n[i];
        tell(p, i, n);
        if (n.taken) p.st.conflicts++;
        if (n.fl & N_DEL) {
            if (n.back) { p.h[i].fl |= H_KEPT; p.st.kept++; } else { p.h[i].fl |= H_GONE; p.st.deleted++; }
            continue;
        }
        if (i >= old) {
            p.st.created++;
            n.to = p.nh;
            p.add_host();                                                  // there is room: made sure of before the commit
        } else {
            if (n.fl & N_MOVED) p.st.moved++;
            if (n.fl & N_CONTENT) p.st.replaced++;
        }
        Host &h = p.h[n.to];
        h.parent = f->n[n.parent].to; h.cname = n.cname; h.hname = n.hname; h.first = n.first; h.size = n.size; h.sig = n.sig;
        h.cgen = f->gen;
        if (n.fl & (N_NEW | N_CONTENT)) h.date = n.date;
        h.fl = (uint8_t)(n.dir ? H_DIR : h.fl & H_RO);
    }
    p.st.runs_done++;
    p.wbase += f->nsel;
}

// ---- the steps ---------------------------------------------------------------------------------------------------------------
bool fold_step(Impl &p, bool now)
{
    if (!p.host_rw || (!p.f && !p.wrote)) return false;
    if (!now && p.retry_at && (int32_t)(p.io->now_ms() - p.retry_at) < 0) return false;
    p.retry_at = 0;
    if (!p.f) {
        if (p.jbad) {
            char j[140];
            snprintf(j, sizeof(j), "%s/journal", p.work);
            if (!p.fs->remove(j) && listed(p.fs, j)) return drop(p, true, "the medium does not take changes");
            p.jbad = false;
        }
        if (p.nleft) {
            uint64_t fr;
            if (!p.fs->free_bytes(p.root, &fr)) return drop(p, true, "the medium does not answer");     // once, not once for each file: a server that hangs takes seconds for each
            drop_work(p);
        }
        if (!begin(p)) return drop(p, true, "not enough memory");
        return true;
    }
    Fold *f = p.f;
    if (f->st < S_APPLY && p.writes != f->writes0) return drop(p, false, "");
    switch (f->st) {
    case S_WALK:
        if (f->qi < f->nq) return walk_dir(p, f->q[f->qi++]) == 0 || drop(p, true, "the card cannot be read or the memory is full");
        f->st = S_PLAN;
        return true;
    case S_PLAN:
        if (!plan(p)) return false;
        if (f->unclear && !now && p.io->now_ms() - p.last_write < FC_UNCLEAR_MS) {     // the machine may be in the middle of something
            uint32_t at = p.last_write + FC_UNCLEAR_MS;
            drop(p, false, "");
            p.retry_at = at ? at : 1;
            return false;
        }
        if (!f->nsel || p.batches > (FC_ENTRIES_MAX + FC_CREATED_MAX) / FC_BATCH_NET + 100) {                                         // the folder is what the card says, as far as it can be read
            if (f->unclear && p.told != p.writes) {
                p.told = p.writes;
                notice("Card: %s: the machine left its card damaged, %u objects were not taken over; the files stay as they were", p.dir, f->bad + f->left);
            }
            if (!f->unclear && !f->nchg) p.done_gen = f->gen;
            p.ptop = f->top;
            fold_free(p);
            p.wrote = false;
            p.batches = 0;
            if (p.told_wait) notice(p.gone ? "Card: what waited is saved on %s. Mount the folder again" : "Card: what waited is saved on %s", p.root + 1, 0u);
            p.told_wait = 0;
            return false;
        }
        while (p.hcap < p.nh + f->nsel) {                                           // finish() must not need memory
            uint32_t nc = p.nb + FC_CREATED_MAX;
            Host *q = nc >= p.nh + f->nsel ? (Host *)realloc(p.h, nc * sizeof(Host)) : 0;
            if (!q) { if (!p.told_wait) notice("Card: %s: more than %u new files since the mount: the later ones cannot be saved", p.dir, (uint32_t)FC_CREATED_MAX); p.told_wait = 1; return drop(p, true, "the index is full"); }
            p.h = q; p.hcap = nc;
        }
        free(f->claim); f->claim = 0;                                               // room for the folders' lists
        f->st = S_CHECK;
        return true;
    case S_CHECK:
        if (f->i < f->nsel) return check(p, f->sel[f->i++]) || drop(p, true, "the folder cannot be read");
        if (f->restart) return drop(p, false, "");
        f->st = S_MAT; f->i = 0;
        return true;
    case S_MAT: {
        if (f->i >= f->nsel) {
            f->st = S_NAMES; f->i = 0;
            return dates(p) || drop(p, true, "the medium did not keep what was written");
        }
        int rc = material(p, f->i);
        if (rc < 0) return drop(p, true, "the medium is full or does not answer");
        if (!rc) f->i++;
        return true;
    }
    case S_NAMES:
        if (f->i < f->nsel) return name_it(p, f->sel[f->i++]) || drop(p, true, "the folder cannot be read");
        f->st = S_COMMIT;
        return true;
    case S_COMMIT:
        if (!commit(p)) return drop(p, true, "the journal cannot be written");
        f->st = S_APPLY;
        return true;
    case S_APPLY:
        if (f->j.done < f->j.n) {
            if (apply_next(p)) return true;
            if (p.st.failed++ < 40) printf("[card] step %u of %u of a save failed, it is tried again\n", (unsigned)f->j.done + 1, (unsigned)f->j.n);
            p.retry_at = p.io->now_ms() + FC_RETRY_MS;
            return false;
        }
        finish(p);
        f->st = S_FINISH; f->i = 0;
        return true;
    default:
        fold_free(p);
        p.wrote = true;                                                            // the next walk finds the rest, or that nothing is left
        p.batches++;
        return true;
    }
}

int fold_all(Impl &p)
{
    if (!p.host_rw) return 0;                                                      // the name in the menu says that changes are lost
    while (p.pending()) {
        uint32_t bad = p.st.failed;
        fold_step(p, true);
        if (p.st.failed != bad) return 1;
    }
    return 0;
}

bool fold_applying(const Impl &p) { return p.f && p.f->st == S_APPLY; }

// The path as the operations done so far have changed it. False: it was deleted.
static bool follow(const Impl &p, char *path, int n)
{
    const Jour &j = p.f->j;
    const size_t rl = strlen(p.root);
    const uint8_t *o = j.ops;
    for (uint32_t k = 0; k < j.done; k++, o += op_len(o)) {
        const uint32_t la = rd16(o + 1), lb = rd16(o + 3);
        const char *in = path + rl;
        if (strncmp(in, (const char *)o + OPH, la) || (in[la] && in[la] != '/')) continue;
        if (o[0] == J_DEL) return false;
        if (o[0] != J_MOVE && o[0] != J_AWAY && o[0] != J_PLACE) continue;
        char t[FS_PATH_MAX];
        if (rl + lb + strlen(in + la) >= sizeof(t)) return false;          // built by hand: the board's printf has no %.*s
        memcpy(t, p.root, rl);
        memcpy(t + rl, o + OPH + la, lb);
        strcpy(t + rl + lb, in + la);
        snprintf(path, n, "%s", t);
    }
    return true;
}

// Where the file of object i is while a journal is carried out: under its name, in the work folder, or its new version when the old one is deleted or was not ours.
void fold_where(const Impl &p, uint32_t i, char *path, int n)
{
    if (!fold_applying(p)) return;
    const bool there = follow(p, path, n);
    char *const s = strrchr(path, '/') + 1;
    if ((!there || p.f->n[i].back) && has_body(p.f->n[i]) && !strncmp(path, p.work, strlen(p.work))) { s[0] = 'n'; follow(p, path, n); }
}

void fold_settle(Impl &p)
{
    while (p.f && p.f->st >= S_APPLY) {
        uint32_t bad = p.st.failed;
        fold_step(p, true);
        if (p.st.failed != bad) return;
    }
}

}
