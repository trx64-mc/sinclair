// The fold-back of the folder card: the folder is brought to what the card says.
//   WALK      the card is read from its root as a FAT reader would; every object is matched with the folder's (by first cluster, then by name) and the differences are noted.
//   CHECK     files changed or added from outside since the card was mounted are found: they keep their name, the machine's version goes beside them ("name~card1.ext").
//   MATERIAL  new content is written to files of the work folder. Up to here a write of the machine, a full medium or a power cut drops the run: the folder has not been touched.
//   COMMIT    the list of host operations (renames, folders, patches, removals) is written to the journal, then its header.
//   APPLY     the operations are carried out, each noted as done in the header. A power cut here is made good by journal_replay at the next mount.
//   FINISH    the index takes over what the folder holds.
// Nothing is deleted unless the card's own FAT has let go of it: an object that is gone from its folder but whose clusters are neither free nor used by another object is kept.
#include "fatcard_impl.h"

namespace fc {

enum { S_WALK, S_PLAN, S_CHECK, S_MAT, S_COMMIT, S_APPLY, S_FINISH };
enum { N_SEEN = 1, N_NEW = 2, N_CONTENT = 4, N_MOVED = 8, N_BAD = 16, N_DEL = 32, N_SEL = 64, N_CONFLICT = 128 };
enum { J_MKDIR = 1, J_AWAY, J_PLACE, J_PATCH, J_DEL };
static const char J_MAGIC[9] = "TRXCARD1";

struct New {                                   // an object as the card shows it now (the index of Host; new objects behind them)
    uint32_t parent, cname, hname, first, size, date, sig, dirty, to;           // to: its place in the index after the run
    uint8_t fl; bool dir, patch, none;                                          // none: it is to be moved and was removed from outside
};
struct Fold {
    int st; uint32_t gen, writes0, t0;
    New *n; uint32_t nn, cap;
    uint32_t *q; uint32_t nq, qi, qcap;        // the folders to walk
    uint32_t *chg; uint32_t nchg, chgcap;      // changed objects, parents before children
    uint8_t *claim;                            // one bit per cluster: it belongs to an object
    uint32_t top;                              // the name pool before the walk
    bool unclear; uint32_t bad, left;
    uint32_t sel[FC_BATCH * 4], nsel, i;       // the batch
    CoreFile *out; uint32_t out_size, pos;     // MATERIAL: the file being written, the position in the object
    uint32_t mc, mk;                           // its cluster and that cluster's index
    char *ops; uint32_t ol, ocap, nops, done, opos;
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

uint32_t work_clean(CoreFs *fs, const char *work, const char *keep)
{
    uint32_t free_no = 0;
    int n;
    FsEntryShort *e = 0;
    for (int cap = 256;; cap *= 4) {
        FsEntryShort *q = (FsEntryShort *)realloc(e, (size_t)cap * sizeof(*e));
        if (!q) { free(e); return NONE; }
        e = q;
        n = fs->list_short(work, e, cap);
        if (n < cap) break;
    }
    for (int i = 0; i < n; i++) {
        char p[200];
        snprintf(p, sizeof(p), "%s/%s", work, e[i].name);
        // a folder in here is somebody's data that could not go back to its place: it stays; so does a file the server does not let go
        if (!e[i].dir && !(keep && !strcasecmp(e[i].name, keep)) && fs->remove(p)) continue;
        uint32_t v = (uint32_t)strtoul(e[i].name + 1, 0, 10);
        if (v >= free_no) free_no = v + 1;
    }
    free(e);
    return n < 0 ? (uint32_t)NONE : free_no;
}

// The new content that dropped runs have written goes; what cannot be removed now is tried again before the next run, which uses the same numbers.
static void drop_work(Impl &p)
{
    bool all = true;
    for (uint32_t k = 0; k < 2 * p.jn; k++) {
        char t[140];
        uint64_t sz;
        bool d;
        snprintf(t, sizeof(t), "%s/%c%u", p.work, k & 1 ? 'p' : 'n', (unsigned)(p.wbase + k / 2));
        if (p.fs->stat(t, &sz, &d) && !p.fs->remove(t)) all = false;
    }
    if (all) p.jn = 0;
}

void fold_free(Impl &p)
{
    Fold *f = p.f;
    if (!f) return;
    if (f->out) p.fs->close(f->out);
    free(f->n); free(f->q); free(f->chg); free(f->claim); free(f->ops); free(f);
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
        if ((f->st == S_MAT || f->st == S_COMMIT) && p.jn < f->nsel) p.jn = f->nsel;
        if (!failed) drop_work(p);                                       // else before the next try: the medium may not answer now, and a journal may name them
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
    n->dir = isdir; n->parent = dir; n->first = first; n->size = size; n->sig = sig; n->dirty = dirty;
    n->date = rd16(e + 24) << 16 | rd16(e + 22);
    n->cname = fresh ? NONE : p.h[i].cname;
    if (fresh || strcmp(p.str(n->cname), name)) { n->cname = p.pool_add(name); if (n->cname == NONE) return false; }
    n->hname = fresh || n->cname != p.h[i].cname ? NONE : p.h[i].hname;   // NONE: made from the card's name in the plan
    if (!good) { n->fl |= N_BAD; f->unclear = true; f->bad++; return true; }
    if (!fresh) {
        const Host &h = p.h[i];
        if (h.parent != dir || n->cname != h.cname) n->fl |= N_MOVED;
        if (!isdir && (size != h.size || (size && (sig != h.sig || dirty)))) n->fl |= N_CONTENT;
        n->patch = !isdir && size == h.size && sig == h.sig && (uint64_t)dirty * SEC * 2 < size && size > 65536;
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
    if (f->nsel >= sizeof(f->sel) / sizeof(f->sel[0])) return false;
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
    if (f->unclear) {
        for (uint32_t i = 1; i < p.nh; i++) f->n[i].fl &= (uint8_t)~N_DEL;
        dels = 0;
    }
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
        if (!fits) return drop(p, true, "too many objects change places at once"), false;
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

// The selected object against the folder as it is now. First round: what was changed outside. Second round, when it is known which objects leave their names: the names of the others.
static bool check(Impl &p, uint32_t i, bool names)
{
    Fold *f = p.f;
    New &n = f->n[i];
    char dir[FS_PATH_MAX], name[NAME_BUF], full[FS_PATH_MAX];
    if (!names && i < p.nh && (n.fl & (N_MOVED | N_CONTENT | N_DEL)) == N_MOVED) {
        uint64_t sz;
        bool dr;
        if (!p.path(i, full, sizeof(full))) return false;
        if (p.fs->stat(full, &sz, &dr)) return true;
        if (listed(p.fs, full)) return false;
        n.none = true;                                                  // removed from outside: there is nothing to move, a folder is made anew
        return true;
    }
    if (!names && i < p.nh && ((n.fl & (N_CONTENT | N_DEL)))) {
        const Host &h = p.h[i];
        bool same = true, foreign = false;
        if (!p.path(h.parent, dir, sizeof(dir)) || !p.path(i, full, sizeof(full))) return false;
        bool isdir = (h.fl & H_DIR) != 0;
        int cap = FC_FOLDER_MAX + 256, cnt;
        FsEntryShort *e = 0;
        for (;; cap *= 2) {
            FsEntryShort *q = (FsEntryShort *)realloc(e, (size_t)cap * sizeof(*e));
            if (!q) { free(e); return false; }
            e = q;
            cnt = p.fs->list_short(isdir ? full : dir, e, cap);
            if (cnt < cap) break;
        }
        if (cnt < 0) { free(e); return isdir; }
        if (!isdir) {
            same = false;
            const char *hn = p.str(h.hname);
            for (int k = 0; k < cnt && !same; k++) {
                same = !e[k].dir && (e[k].cut ? !strncmp(e[k].name, hn, sizeof(e[k].name) - 1) : !strcmp(e[k].name, hn)) && e[k].size == h.size &&
                       (!h.date || ((uint32_t)e[k].fdate << 16 | e[k].ftime) == h.date);
            }
        } else {                                                        // a folder goes only when nothing is in it that the card does not know
            for (int k = 0; k < cnt && !foreign; k++) {
                if (is_junk(e[k].name)) continue;
                bool known = false;
                for (uint32_t j = 1; j < p.nh && !known; j++) known = p.h[j].parent == i && (f->n[j].fl & N_SEL) && !(p.h[j].fl & H_KEPT) && !(f->n[j].fl & N_CONFLICT) &&
                                                                       !strncmp(p.str(p.h[j].hname), e[k].name, sizeof(e[k].name) - 1);
                foreign = !known;
            }
        }
        free(e);
        if (n.fl & N_DEL) {
            uint64_t sz;
            bool dr;
            if (!same && !isdir && !p.fs->stat(full, &sz, &dr)) { n.fl |= N_CONFLICT; return true; }           // gone already
            if (!same || foreign || (h.fl & H_RO)) {
                n.fl |= N_CONFLICT;
                notice(h.fl & H_RO ? "Card: %s is read only and stays in the folder" : "Card: %s was changed outside and stays in the folder", p.str(h.hname), 0u);
            }
            return true;
        }
        if (!same || (h.fl & H_RO)) { n.fl |= N_CONFLICT; n.patch = false; }
    }
    if (!names || (n.fl & N_DEL)) return true;
    if (!(n.fl & (N_NEW | N_MOVED | N_CONFLICT))) { n.hname = p.h[i].hname; return true; }
    host_name(p.str(n.cname), name, sizeof(name));
    uint32_t par = n.parent;
    bool clash = (n.fl & N_CONFLICT) != 0;
    if (par < p.nh && p.path(par, dir, sizeof(dir))) {
        char base[NAME_BUF];
        snprintf(base, sizeof(base), "%s", name);
        for (uint32_t k = 1; k < 100; k++) {
            uint64_t sz;
            bool dr, taken = clash && k == 1;
            if (!taken) {
                if (snprintf(full, sizeof(full), "%s/%s", dir, name) >= (int)sizeof(full)) return false;
                taken = p.fs->stat(full, &sz, &dr);
                for (uint32_t j = 1; taken && j < p.nh; j++) {          // it is one of ours that leaves the name in this batch
                    if (p.h[j].parent == par && !(p.h[j].fl & H_GONE) && (f->n[j].fl & N_SEL) && !(f->n[j].fl & N_CONFLICT) && (f->n[j].fl & (N_MOVED | N_DEL)) && same_name(p.str(p.h[j].hname), name)) taken = false;
                }
                if (p.base_is_root && !par && same_name(name, "trx64")) taken = true;
            }
            if (!taken) break;
            snprintf(name, sizeof(name), "%s", base);
            if (!beside(name, sizeof(name), k)) return false;
        }
        if (strcmp(name, base)) {
            p.st.conflicts++;
            notice(clash ? "Card: a file was changed outside; the machine's version is %s" : "Card: the name was taken in the folder; the machine's object is %s", name, 0u);
        }
    }
    n.hname = !strcmp(name, p.str(n.cname)) ? n.cname : p.pool_add(name);
    return n.hname != NONE;
}

// ---- MATERIAL ----------------------------------------------------------------------------------------------------------------
static bool emit(Impl &p, char kind, uint32_t k, const void *d, uint32_t n)
{
    Fold *f = p.f;
    char t[140];
    work_name(p, t, sizeof(t), kind, k);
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
    char kind = n.patch ? 'p' : 'n';
    if (f->pos == 0) { f->mc = n.first; f->mk = 0; }
    if (f->pos < n.size) {
        bool ok = true;
        uint32_t at = f->pos / p.cl_bytes();
        for (; f->mk < at; f->mk++) f->mc = p.fat(f->mc, &ok);
        if (!ok || f->mc < 2 || f->mc >= p.limit) return -1;
        uint32_t in = f->pos % p.cl_bytes(), len = p.cl_bytes() - in, lba = p.cl_lba(f->mc) + in / SEC;
        if (len > FC_CHUNK - 8) len = FC_CHUNK - SEC;
        if (len > n.size - f->pos) len = n.size - f->pos;
        uint32_t secs = (len + SEC - 1) / SEC;
        if (n.patch && !p.is_dirty(lba, secs, p.h[i].cgen < p.done_gen ? p.done_gen : p.h[i].cgen, 0)) { f->pos += len; return 1; }
        // a sector that comes from another object's file, or from another place of this one: that file is about to change, so the sector moves to the scratch file
        for (uint32_t s = 0; s < secs; s++) {
            if (p.overlaid(lba + s)) continue;
            int bi = p.find_base(f->mc);
            if (bi < 0 || (p.b[bi].attr & 0x10) || (bi == (int)i && f->mc - p.b[bi].pos == at && !(n.fl & N_CONFLICT))) continue;
            uint8_t sec[SEC];
            if (!p.view(lba + s, 1, sec) || !p.put_scratch(lba + s, sec, p.done_gen)) return -1;
        }
        uint8_t *d = f->buf + (n.patch ? 8 : 0);
        if (!p.view(lba, secs, d)) return -1;
        if (n.patch) { wr32(f->buf, f->pos); wr32(f->buf + 4, len); }
        if (!emit(p, kind, k, f->buf, len + (n.patch ? 8 : 0))) return -1;
        f->pos += len;
        return 1;
    }
    if (!f->out && !emit(p, kind, k, "", 0)) return -1;                    // an empty file
    bool ok = f->out->sync();
    p.fs->close(f->out);
    f->out = 0;
    f->pos = 0;
    return ok ? 0 : -1;
}

// ---- the journal -------------------------------------------------------------------------------------------------------------
// Header (512 bytes): magic, u32 operations, done, length, crc of the list, crc of the first 24 bytes without `done`. Behind it the list: type, two u16 lengths, two paths below the medium's root.
static bool op(Impl &p, int type, const char *a, const char *b)
{
    Fold *f = p.f;
    uint32_t r = (uint32_t)strlen(p.root), la = (uint32_t)strlen(a) - r, lb = b ? (uint32_t)strlen(b) - r : 0, need = f->ol + 5 + la + lb;
    if (need > f->ocap) {
        char *q = (char *)realloc(f->ops, need * 2);
        if (!q) return false;
        f->ops = q; f->ocap = need * 2;
    }
    uint8_t *o = (uint8_t *)f->ops + f->ol;
    o[0] = (uint8_t)type;
    wr16(o + 1, la); wr16(o + 3, lb);
    memcpy(o + 5, a + r, la);
    if (b) memcpy(o + 5 + la, b + r, lb);
    f->ol = need;
    f->nops++;
    return true;
}

static bool new_path(Impl &p, uint32_t i, char *out, int n)
{
    uint32_t chain[64];
    int d = 0;
    Fold *f = p.f;
    while (i) {
        if (d == 64) return false;
        chain[d++] = i;
        i = f->n[i].fl & N_SEL ? f->n[i].parent : p.h[i].parent;
    }
    int l = snprintf(out, n, "%s", p.dir);
    while (d-- && l < n) l += snprintf(out + l, n - l, "/%s", p.str(f->n[chain[d]].fl & N_SEL ? f->n[chain[d]].hname : p.h[chain[d]].hname));
    return l < n;
}

static void sort_sel(Impl &p, bool now, bool down)
{
    Fold *f = p.f;
    // the numbers of the work files are positions in sel, so the order is kept in `chg`, whose first entries are free by now
    for (uint32_t a = 0; a < f->nsel; a++) {
        uint32_t v = a, da = depth(p, f->sel[a], now), j = a;
        for (; j > 0; j--) {
            uint32_t dj = depth(p, f->sel[f->q[j - 1]], now);
            if (down ? dj >= da : dj <= da) break;
            f->q[j] = f->q[j - 1];
        }
        f->q[j] = v;
    }
}

static void header(const Fold *f, uint8_t *h)
{
    memset(h, 0, SEC);
    memcpy(h, J_MAGIC, 8);
    wr32(h + 8, f->nops); wr32(h + 12, f->ol); wr32(h + 16, crc(0, f->ops, f->ol));
    wr32(h + 20, crc(0, h, 20));
    wr32(h + 24, f->done);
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
    bool ok = f->qcap >= f->nsel || (f->q = (uint32_t *)realloc(f->q, sizeof(f->sel))) != 0;
    if (ok && f->qcap < f->nsel) f->qcap = sizeof(f->sel) / 4;
    if (!ok) return false;
    sort_sel(p, false, true);
    for (uint32_t x = 0; x < f->nsel && ok; x++) {                         // away: the deepest first, so every old path still holds
        uint32_t k = f->q[x], i = f->sel[k], fl = f->n[i].fl;
        if (i >= p.nh || (fl & N_CONFLICT) || f->n[i].none || !((fl & (N_DEL | N_MOVED)) || ((fl & N_CONTENT) && !f->n[i].patch))) continue;
        if ((fl & N_DEL) && !goes_away(p, i)) continue;
        work_name(p, b, sizeof(b), 'o', k);
        ok = p.path(i, a, sizeof(a)) && op(p, J_AWAY, a, b);
    }
    sort_sel(p, true, false);
    for (uint32_t x = 0; x < f->nsel && ok; x++) {                         // into place: a folder before what is in it
        uint32_t k = f->q[x], i = f->sel[k], fl = f->n[i].fl;
        if (fl & N_DEL) continue;
        ok = new_path(p, i, b, sizeof(b));
        if (!ok) break;
        if (((fl & N_NEW) || f->n[i].none) && f->n[i].dir) { ok = op(p, J_MKDIR, b, 0); continue; }
        bool body = (fl & (N_NEW | N_CONTENT)) && !f->n[i].patch;
        if (!body && (!(fl & N_MOVED) || f->n[i].none)) continue;
        work_name(p, a, sizeof(a), body ? 'n' : 'o', k);
        ok = op(p, J_PLACE, a, b);
    }
    for (uint32_t k = 0; k < f->nsel && ok; k++) {
        uint32_t i = f->sel[k];
        if (!f->n[i].patch || !(f->n[i].fl & N_CONTENT)) continue;
        work_name(p, a, sizeof(a), 'p', k);
        ok = new_path(p, i, b, sizeof(b)) && op(p, J_PATCH, a, b) && op(p, J_DEL, a, 0);
    }
    sort_sel(p, false, true);
    for (uint32_t x = 0; x < f->nsel && ok; x++) {                         // last of all the old versions and what the machine deleted
        uint32_t k = f->q[x], i = f->sel[k], fl = f->n[i].fl;
        if (i >= p.nh || (fl & N_CONFLICT) || !((fl & N_DEL) || ((fl & N_CONTENT) && !f->n[i].patch))) continue;
        if ((fl & N_DEL) && !goes_away(p, i)) ok = p.path(i, a, sizeof(a));
        else work_name(p, a, sizeof(a), 'o', k);
        ok = ok && op(p, J_DEL, a, 0);
    }
    if (!ok) return false;
    uint8_t h[SEC];
    char j[140];
    snprintf(j, sizeof(j), "%s/journal", p.work);
    memset(h, 0, SEC);
    if (!p.fs->save(j, h, SEC)) return false;
    p.jbad = true;                                                         // from here a failure leaves a journal that is whole or not
    CoreFile *o = p.fs->open(j, true);
    header(f, h);
    ok = o && o->writable() && o->write(SEC, f->ops, f->ol) && o->sync() && o->write(0, h, SEC) && o->sync();
    if (o) p.fs->close(o);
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

// For a path whose stat failed: 0 its folder was read and it is not in it, -1 it is there or it cannot be told.
static int listed(CoreFs *fs, const char *path)
{
    uint64_t sz;
    bool d;
    char up[FS_PATH_MAX + 64];
    const char *s = strrchr(path, '/');
    if (!s || s == path || (size_t)(s - path) >= sizeof(up)) return -1;
    snprintf(up, sizeof(up), "%.*s", (int)(strcspn(path + 1, "/") + 1), path);
    if (!fs->free_bytes(up, &sz)) return -1;                               // the medium does not answer: not one wait for each folder on the way up
    memcpy(up, path, (size_t)(s - path)); up[s - path] = 0;
    int cap = FC_FOLDER_MAX + 256, n = -1;
    FsEntryShort *e = 0;
    for (;; cap *= 2) {
        FsEntryShort *q = (FsEntryShort *)realloc(e, (size_t)cap * sizeof(*e));
        if (!q) { free(e); return -1; }
        e = q;
        n = fs->list_short(up, e, cap);
        if (n < cap) break;
    }
    int r = n < 0 ? (here(fs, up, 0) == 0 ? 0 : -1) : 0;
    for (int k = 0; k < n && !r; k++) if (e[k].cut ? !strncasecmp(e[k].name, s + 1, sizeof(e[k].name) - 1) : same_name(e[k].name, s + 1)) r = -1;
    free(e);
    if (!r && n >= 0 && (fs->why()[0] || fs->stat(path, &sz, &d))) r = -1;      // a list that ends early; a name the list does not show (".x", hidden), and the server answers now
    return r;
}

static bool remove_dir(CoreFs *fs, const char *path)                       // with what a PC left in it; a folder that holds anything else stays, and that is no failure
{
    FsEntryShort e[8];
    int n = fs->list_short(path, e, 8);
    char t[FS_PATH_MAX];
    while (n > 0) {
        for (int i = 0; i < n; i++) {
            if (e[i].dir || e[i].cut || !is_junk(e[i].name) || snprintf(t, sizeof(t), "%s/%s", path, e[i].name) >= (int)sizeof(t)) return true;
            if (!fs->remove(t)) return false;
        }
        n = fs->list_short(path, e, 8);
    }
    return fs->remove(path);
}

// One operation; every one can be done again when it was cut off before it was noted as done. `asked`: the medium was asked for the change itself.
static bool apply_at(CoreFs *fs, const char *root, const uint8_t *o, uint8_t *buf, char (&a)[FS_PATH_MAX + 64], char (&b)[FS_PATH_MAX + 64], bool *asked)
{
    uint32_t la = rd16(o + 1), lb = rd16(o + 3), rl = (uint32_t)strlen(root);
    bool dir = false;
    if (rl + la >= sizeof(a) || rl + lb >= sizeof(b)) return false;
    memcpy(a, root, rl); memcpy(a + rl, o + 5, la); a[rl + la] = 0;
    memcpy(b, root, rl); memcpy(b + rl, o + 5 + la, lb); b[rl + lb] = 0;
    const int ha = o[0] == J_MKDIR ? 0 : here(fs, a, &dir), hb = o[0] == J_MKDIR || o[0] == J_DEL ? 0 : here(fs, b, 0);
    if (ha < 0 || hb < 0) return false;                                    // tried again later
    const bool there = ha > 0;
    switch (o[0]) {
    case J_MKDIR: *asked = true; return fs->mkdir(a);
    case J_AWAY:
        if (!there || hb) return hb != 0;                                  // done already; neither file: a look that failed, or somebody took it. Going on could cost the only copy
        *asked = true;
        return fs->rename(a, b);
    case J_PLACE: {
        if (!there) return hb != 0;
        int taken = hb;
        for (uint32_t k = 1; k < 100 && taken > 0; k++) {      // somebody put a file there since the check: it stays
            char *s = strrchr(b, '/') + 1;
            if (k > 1) { memcpy(b, root, rl); memcpy(b + rl, o + 5 + la, lb); b[rl + lb] = 0; s = strrchr(b, '/') + 1; }
            if (!beside(s, (int)(sizeof(b) - (size_t)(s - b)), k)) return false;
            taken = here(fs, b, 0);
        }
        *asked = !taken;
        return !taken && fs->rename(a, b);
    }
    case J_PATCH: {
        if (!there || !hb) return false;
        CoreFile *in = fs->open(a, false), *out = fs->open(b, true);
        bool ok = in && out && out->writable();
        *asked = in && !ok;
        for (uint64_t at = 0; ok && at < in->size(); ) {
            uint32_t len = 0, off = 0;
            ok = in->read(at, buf, 8);
            off = rd32(buf); len = rd32(buf + 4);
            ok = ok && len <= FC_CHUNK && in->read(at + 8, buf, len);
            if (ok && (uint64_t)off + len <= out->size()) ok = out->write(off, buf, len);
            at += 8 + len;
        }
        ok = ok && out->sync();
        if (in) fs->close(in);
        if (out) fs->close(out);
        return ok;
    }
    case J_DEL:
        // what cannot be removed though the medium answers stays: an old version the server does not let go (the new one is in place), a folder with files the board does not list (".DS_Store", hidden ones).
        // A medium that has gone or is write protected shows at the next write, which notes the step as done
        return !there || (dir ? remove_dir(fs, a) : fs->remove(a)) || here(fs, a, 0) >= 0;
    }
    return false;
}

char g_refused[FS_PATH_MAX + 64];
static bool apply(CoreFs *fs, const char *root, const uint8_t *o, uint8_t *buf)
{
    char a[FS_PATH_MAX + 64], b[FS_PATH_MAX + 64];
    bool asked = false;
    g_refused[0] = 0;
    if (apply_at(fs, root, o, buf, a, b, &asked)) return true;
    if (asked && !local_root(root) && here(fs, a, 0) >= 0) snprintf(g_refused, sizeof(g_refused), "%s", (o[0] == J_PLACE || o[0] == J_PATCH ? b : a) + 1);
    return false;
}

static bool mark_done(CoreFs *fs, const char *work, uint8_t *h, uint32_t done)
{
    char j[140];
    snprintf(j, sizeof(j), "%s/journal", work);
    CoreFile *o = fs->open(j, true);
    wr32(h + 24, done);
    bool ok = o && o->writable() && o->write(0, h, SEC) && o->sync();
    if (o) fs->close(o);
    return ok;
}

bool journal_replay(CoreFs *fs, const char *root, const char *work, uint32_t *count, char *msg, int mn)
{
    char j[140];
    uint8_t h[SEC];
    *count = 0;
    snprintf(j, sizeof(j), "%s/journal", work);
    static const char *const cannot = "An earlier save on %s cannot be finished: is it write protected or full? The new content is in %s";
    CoreFile *f = fs->open(j, false);
    if (!f && !listed(fs, j)) return true;
    if (!f) { snprintf(msg, mn, cannot, root + 1, work + 1); return false; }             // it is there: what it names must not be cleaned away
    const bool full = f->size() >= SEC, read = full && f->read(0, h, SEC);
    bool zero = true;
    for (int i = 0; read && i < SEC; i++) zero = zero && !h[i];
    bool ok = read && !memcmp(h, J_MAGIC, 8) && rd32(h + 20) == crc(0, h, 20);
    uint32_t n = ok ? rd32(h + 8) : 0, len = ok ? rd32(h + 12) : 0, done = ok ? rd32(h + 24) : 0;
    const bool nothing = !full || (read && zero) || (ok && done == n);     // never committed, or carried out; all else may name the only copy of a file
    const bool open_ops = !nothing && ok && done < n && f->size() >= SEC + (uint64_t)len;
    uint8_t *ops = open_ops ? (uint8_t *)malloc(len + FC_CHUNK) : 0;
    ok = ops && f->read(SEC, ops, len) && crc(0, ops, len) == rd32(h + 16);
    fs->close(f);
    if (open_ops && !ops) { snprintf(msg, mn, "Not enough memory for this folder."); return false; }
    if (!nothing && !ok) {
        free(ops);
        snprintf(msg, mn, "An earlier save on %s is not complete and its list is damaged. Copy the new content out of %s, then delete that folder", root + 1, work + 1);
        return false;
    }
    if (!ops) return true;                                                 // never committed, or carried out: nothing to do
    uint32_t at = 0;
    for (uint32_t i = 0; ok && i < n && at + 5 <= len; i++) {
        if (i >= done) {
            ok = apply(fs, root, ops + at, ops + len) && mark_done(fs, work, h, i + 1);
            if (ok) ++*count;
        }
        at += 5 + rd16(ops + at + 1) + rd16(ops + at + 3);
    }
    free(ops);
    if (!ok && g_refused[0]) {
        char at[48];
        fs_short_name(at, sizeof(at), g_refused);
        snprintf(msg, mn, "An earlier save waits at %s: the server does not allow changes there. The new content is in %s", at, work + 1);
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
    const uint8_t *o = (const uint8_t *)f->ops + f->opos;
    if (!apply(p.fs, p.root, o, f->buf)) return false;
    uint8_t h[SEC];
    header(f, h);
    if (!mark_done(p.fs, p.work, h, f->done + 1)) return false;
    f->opos += 5 + rd16(o + 1) + rd16(o + 3);
    f->done++;
    return true;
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
        if (n.fl & N_DEL) {
            if (n.fl & N_CONFLICT) { p.h[i].fl |= H_KEPT; p.st.kept++; } else { p.h[i].fl |= H_GONE; p.st.deleted++; }
            continue;
        }
        if (i >= old || (n.fl & N_CONFLICT)) {
            if (i < old) { p.h[i].fl |= H_KEPT; p.st.kept++; } else p.st.created++;
            n.to = p.nh;
            p.add_host();                                                  // there is room: made sure of before the commit
        } else {
            if (n.fl & N_MOVED) p.st.moved++;
            if (n.fl & N_CONTENT) { if (n.patch) p.st.patched++; else p.st.replaced++; }
        }
        Host &h = p.h[n.to];
        h.parent = f->n[n.parent].to; h.cname = n.cname; h.hname = n.hname; h.first = n.first; h.size = n.size; h.sig = n.sig;
        h.cgen = f->gen;
        if (n.fl & (N_NEW | N_CONTENT)) h.date = 0;
        h.fl = (uint8_t)(n.dir ? H_DIR : h.fl & H_RO);
    }
    p.st.runs_done++;
    p.wbase += f->nsel;
    p.jn = 0;
}

// The dates the medium gave the files of this batch, for the next look for changes from outside. One folder a call; false when all are known.
static bool dates(Impl &p)
{
    Fold *f = p.f;
    for (; f->i < f->nsel; f->i++) {
        const New &a = f->n[f->sel[f->i]];
        if (a.dir || (a.fl & N_DEL) || !(a.fl & (N_NEW | N_CONTENT)) || p.h[a.to].date) continue;
        char dir[FS_PATH_MAX];
        uint32_t par = p.h[a.to].parent;
        FsEntryShort *e = 0;
        int cap = FC_FOLDER_MAX + 256, n = -1;
        for (; p.path(par, dir, sizeof(dir)); cap *= 2) {
            FsEntryShort *q = (FsEntryShort *)realloc(e, (size_t)cap * sizeof(*e));
            if (!q) break;
            e = q;
            n = p.fs->list_short(dir, e, cap);
            if (n < cap) break;
        }
        for (uint32_t k = f->i; k < f->nsel; k++) {
            const New &m = f->n[f->sel[k]];
            if (m.dir || (m.fl & N_DEL) || p.h[m.to].parent != par) continue;
            for (int x = 0; x < n; x++) if (!e[x].dir && !strncmp(e[x].name, p.str(p.h[m.to].hname), sizeof(e[x].name) - 1)) { p.h[m.to].date = (uint32_t)e[x].fdate << 16 | e[x].ftime; break; }
        }
        free(e);
        f->i++;
        return true;
    }
    return false;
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
            if (here(p.fs, j, 0) && !p.fs->remove(j)) return drop(p, true, "the medium does not take changes");
            p.jbad = false;
        }
        if (p.jn) {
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
        if (f->i < 2 * f->nsel) { const uint32_t k = f->i++; return check(p, f->sel[k % f->nsel], k >= f->nsel) || drop(p, true, "the folder cannot be read"); }
        f->st = S_MAT; f->i = 0;
        return true;
    case S_MAT: {
        if (f->i >= f->nsel) { f->st = S_COMMIT; return true; }
        int rc = material(p, f->i);
        if (rc < 0) return drop(p, true, "the medium is full or does not answer");
        if (!rc) f->i++;
        return true;
    }
    case S_COMMIT:
        if (!commit(p)) return drop(p, true, "the journal cannot be written");
        f->st = S_APPLY;
        return true;
    case S_APPLY:
        if (f->done < f->nops) {
            if (apply_next(p)) return true;
            if (p.st.failed++ < 40) printf("[card] step %u of %u of a save failed, it is tried again\n", (unsigned)f->done + 1, (unsigned)f->nops);
            p.retry_at = p.io->now_ms() + FC_RETRY_MS;
            return false;
        }
        finish(p);
        f->st = S_FINISH; f->i = 0;
        return true;
    default:
        if (dates(p)) return true;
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

void fold_where(const Impl &p, char *path, int n)
{
    const Fold *f = p.f;
    if (!fold_applying(p)) return;
    const size_t rl = strlen(p.root);
    const uint8_t *o = (const uint8_t *)f->ops;
    for (uint32_t k = 0; k < f->done; k++) {
        const uint32_t la = rd16(o + 1), lb = rd16(o + 3);
        const char *in = path + rl;
        if ((o[0] == J_AWAY || o[0] == J_PLACE) && !strncmp(in, (const char *)o + 5, la) && (!in[la] || in[la] == '/')) {
            char t[FS_PATH_MAX];
            snprintf(t, sizeof(t), "%s%.*s%s", p.root, (int)lb, (const char *)o + 5 + la, in + la);
            snprintf(path, n, "%s", t);
        }
        o += 5 + la + lb;
    }
}

void fold_settle(Impl &p, bool now)
{
    if (!now && p.retry_at && (int32_t)(p.io->now_ms() - p.retry_at) < 0) return;
    while (p.f && p.f->st >= S_APPLY) {
        uint32_t bad = p.st.failed;
        fold_step(p, true);
        if (p.st.failed != bad) return;
    }
}

}
