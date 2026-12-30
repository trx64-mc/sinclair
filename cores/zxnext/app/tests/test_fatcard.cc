// T387: the folder card (lib/fatcard.h) against a FAT32 driver written here (struct Fat: it shares no code with the library) that does to the card what a machine's system does:
// it follows MBR, boot sector, FAT and directories, allocates first fit, writes long names, and leaves the card in the middle of a change when it is told to. All data is made up.
// FATCARD_DUMP=<dir>: the card of S1 and the one of S4 after the machine's writes are also written there as sparse images, for fsck_msdos.
#include <map>
#include <ctime>
#include <set>
#include <string>
#include <vector>
#include "check.h"
#include "fakes.h"
#include "fatcard.h"

typedef std::vector<uint8_t> Bytes;
typedef std::map<std::string, Bytes> Tree;                    // "dir/" for a folder, the path below the card's root for a file
static uint32_t g16(const uint8_t *p) { return p[0] | p[1] << 8; }
static uint32_t g32(const uint8_t *p) { return g16(p) | g16(p + 2) << 16; }
static void p16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void p32(uint8_t *p, uint32_t v) { p16(p, v); p16(p + 2, v >> 16); }
static Bytes pat(size_t n, uint32_t seed) { Bytes v(n); uint32_t x = seed * 2654435761u + 1; for (size_t i = 0; i < n; i++) { x = x * 1103515245u + 12345; v[i] = (uint8_t)(x >> 16); } return v; }

struct Fat {
    CoreFile *d; uint32_t part, spc, fat, fsz, data, root, ncl; int errors; uint32_t hint, lowest; bool reuse = false;            // lowest: no cluster below it is free; reuse: a new entry goes into the first hole that deleted ones left
    explicit Fat(CoreFile *f) : d(f), errors(0), hint(2), lowest(2)
    {
        uint8_t b[512];
        rd(0, b);
        part = g32(b + 454);
        if (b[510] != 0x55 || b[450] != 0x0C) err("MBR");
        rd(part, b);
        spc = b[13]; fat = part + g16(b + 14); fsz = g32(b + 36); data = fat + b[16] * fsz; root = g32(b + 44);
        ncl = (g32(b + 32) - (data - part)) / spc;
        if (b[510] != 0x55 || g16(b + 11) != 512 || ncl < 65525 || g32(b + 28) != part || (uint64_t)(part + g32(b + 32)) * 512 != d->size() || fsz * 128 < ncl + 2) err("boot sector");
    }
    void err(const char *w) { errors++; printf("card: %s\n", w); }
    void rd(uint32_t lba, uint8_t *b) { if (!d->read((uint64_t)lba * 512, b, 512)) { memset(b, 0, 512); err("read"); } }
    uint8_t fs_[512]; uint32_t fl_ = 0;                      // the FAT sector read last, as a machine's system keeps it
    void wr(uint32_t lba, const uint8_t *b) { fl_ = 0; d->write((uint64_t)lba * 512, b, 512); }
    uint32_t next(uint32_t c) { if (fl_ != fat + c / 128) { rd(fat + c / 128, fs_); fl_ = fat + c / 128; } return g32(fs_ + c % 128 * 4) & 0x0FFFFFFF; }
    void link(uint32_t c, uint32_t v) { for (int k = 0; k < 2; k++) { uint8_t b[512]; rd(fat + k * fsz + c / 128, b); p32(b + c % 128 * 4, v); wr(fat + k * fsz + c / 128, b); } }
    uint32_t lba(uint32_t c) { return data + (c - 2) * spc; }
    std::vector<uint32_t> chain(uint32_t c)
    {
        std::vector<uint32_t> v;
        while (c >= 2 && c < ncl + 2 && v.size() <= ncl) { v.push_back(c); c = next(c); }
        if (c < 0x0FFFFFF8 && !v.empty()) err("chain");
        return v;
    }
    uint32_t alloc(uint32_t after)                            // first fit
    {
        uint8_t b[512];
        for (uint32_t s = lowest / 128; s < fsz; s++) {
            rd(fat + s, b);
            for (uint32_t i = 0; i < 128; i++) {
                uint32_t c = s * 128 + i;
                if (c < 2 || c >= ncl + 2 || g32(b + i * 4)) continue;
                link(c, 0x0FFFFFFF); lowest = c + 1;
                if (after) link(after, c);
                return c;
            }
        }
        err("card full");
        return 0;
    }
    struct Ent { std::string name; uint32_t first, size, slot, n; bool dir; uint8_t raw[32]; };
    std::vector<Ent> list(uint32_t dir)
    {
        std::vector<Ent> v;
        std::u16string ln; uint32_t start = 0, slot = 0; uint8_t sum = 0;
        std::set<std::string> sfns, names;
        for (uint32_t c : chain(dir)) for (uint32_t s = 0; s < spc; s++) {
            uint8_t b[512];
            rd(lba(c) + s, b);
            for (int i = 0; i < 16; i++, slot++) {
                uint8_t *e = b + i * 32;
                if (!e[0]) return v;
                if (e[0] == 0xE5) { ln.clear(); continue; }
                if (e[11] == 0x0F) {
                    if (e[0] & 0x40) { ln.assign((e[0] & 0x1F) * 13, 0); start = slot; sum = e[13]; }
                    static const int at[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
                    for (int k = 0; k < 13; k++) ln[((e[0] & 0x1F) - 1) * 13 + k] = (char16_t)g16(e + at[k]);
                    if (e[13] != sum) err("long name");
                    continue;
                }
                if (e[11] & 8) { ln.clear(); continue; }
                Ent x; x.slot = ln.empty() ? slot : start; x.n = slot - x.slot + 1; x.dir = e[11] & 0x10; x.first = g16(e + 26) | g16(e + 20) << 16; x.size = g32(e + 28);
                memcpy(x.raw, e, 32);
                std::string sf((char *)e, 11);
                if (!ln.empty()) {
                    uint8_t q = 0; for (int k = 0; k < 11; k++) q = (uint8_t)((q >> 1 | q << 7) + e[k]);
                    if (q != sum) err("checksum of a long name");
                    for (char16_t ch : ln) { if (!ch || ch == 0xFFFF) break; if (ch < 0x80) x.name += (char)ch; else if (ch < 0x800) { x.name += (char)(0xC0 | ch >> 6); x.name += (char)(0x80 | (ch & 63)); } else { x.name += (char)(0xE0 | ch >> 12); x.name += (char)(0x80 | (ch >> 6 & 63)); x.name += (char)(0x80 | (ch & 63)); } }
                } else {
                    for (int k = 0; k < 11; k++) { if (k == 8 && e[8] != ' ') x.name += '.'; if (e[k] != ' ') x.name += (char)e[k]; }
                }
                ln.clear();
                if (!sfns.insert(sf).second) err("two entries with one short name");
                if (x.name == "." || x.name == "..") { if (x.name == "." && x.first != dir) err("."); continue; }
                if (!names.insert(x.name).second) err("two entries with one name");
                v.push_back(x);
            }
        }
        return v;
    }
    Bytes content(const Ent &e)
    {
        Bytes v; std::vector<uint32_t> c = chain(e.first);
        uint32_t need = (e.size + spc * 512 - 1) / (spc * 512);
        if (c.size() < need) err("a file shorter than its size");
        v.resize((size_t)need * spc * 512);
        for (uint32_t i = 0; i < need && i < c.size(); i++) if (!d->read((uint64_t)lba(c[i]) * 512, &v[(size_t)i * spc * 512], spc * 512)) err("read");
        v.resize(e.size);
        return v;
    }
    void walk(uint32_t dir, const std::string &at, Tree &t, std::set<uint32_t> &used)
    {
        for (uint32_t c : chain(dir)) if (!used.insert(c).second) err("a cluster with two owners");
        for (Ent &e : list(dir)) {
            if (e.dir) { t[at + e.name + "/"]; walk(e.first, at + e.name + "/", t, used); continue; }
            t[at + e.name] = content(e);
            if (e.first) for (uint32_t c : chain(e.first)) if (!used.insert(c).second) err("a cluster with two owners");
        }
    }
    Tree tree() { Tree t; std::set<uint32_t> u; walk(root, "", t, u); return t; }
    bool find(const std::string &path, uint32_t *dir, Ent *out)
    {
        uint32_t c = root; size_t a = 0;
        for (;;) {
            size_t z = path.find('/', a); std::string n = path.substr(a, z == std::string::npos ? z : z - a); bool hit = false;
            *dir = c;
            for (Ent &e : list(c)) if (e.name == n) { *out = e; hit = true; }
            if (z == std::string::npos) return hit;
            if (!hit) return false;
            c = out->first; a = z + 1;
        }
    }
    void slot_rw(uint32_t dir, uint32_t slot, uint8_t *e, bool write)
    {
        std::vector<uint32_t> c = chain(dir); uint32_t per = spc * 16;
        while (slot / per >= c.size()) { uint32_t n = alloc(c.back()); uint8_t z[512] = { 0 }; for (uint32_t s = 0; s < spc; s++) wr(lba(n) + s, z); c.push_back(n); }
        uint32_t l = lba(c[slot / per]) + slot % per / 16; uint8_t b[512];
        rd(l, b);
        if (write) { memcpy(b + slot % 16 * 32, e, 32); wr(l, b); } else memcpy(e, b + slot % 16 * 32, 32);
    }
    void enter(const std::string &path, uint32_t first, uint32_t size, bool isdir)
    {
        uint32_t dir; Ent x; find(path, &dir, &x);
        std::string n = path.substr(path.rfind('/') == std::string::npos ? 0 : path.rfind('/') + 1);
        uint8_t e[32]; memset(e, 0, 32);
        char s[12]; snprintf(s, sizeof(s), "M%07XX  ", (unsigned)(hint++ * 7919 & 0xFFFFFFF)); memcpy(e, s, 11);
        uint8_t q = 0; for (int k = 0; k < 11; k++) q = (uint8_t)((q >> 1 | q << 7) + e[k]);
        e[11] = isdir ? 0x10 : 0x20; p16(e + 26, first); p16(e + 20, first >> 16); p32(e + 28, size); p16(e + 24, 0x5C21);
        uint32_t nl = (uint32_t)(n.size() + 12) / 13, slot = 0;
        for (uint32_t run = 0;; slot++) {
            uint8_t t[32];
            slot_rw(dir, slot, t, false);
            if (!t[0]) break;
            run = reuse && t[0] == 0xE5 ? run + 1 : 0;
            if (run == nl + 1) { slot -= nl; break; }
        }
        for (uint32_t k = nl; k; k--, slot++) {
            uint8_t l[32]; memset(l, 0, 32); l[0] = (uint8_t)(k | (k == nl ? 0x40 : 0)); l[11] = 0x0F; l[13] = q;
            static const int at[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
            for (uint32_t i = 0; i < 13; i++) { size_t o = (k - 1) * 13 + i; p16(l + at[i], o < n.size() ? (uint8_t)n[o] : o == n.size() ? 0 : 0xFFFF); }
            slot_rw(dir, slot, l, true);
        }
        slot_rw(dir, slot, e, true);
    }
    void leave(uint32_t dir, const Ent &e) { for (uint32_t i = 0; i < e.n; i++) { uint8_t b[32]; slot_rw(dir, e.slot + i, b, false); b[0] = 0xE5; slot_rw(dir, e.slot + i, b, true); } }
    void freec(uint32_t c) { while (c >= 2 && c < ncl + 2) { uint32_t n = next(c); link(c, 0); if (c < lowest) lowest = c; c = n; } }
    uint32_t store(const Bytes &v)
    {
        uint32_t first = 0, last = 0;
        for (size_t o = 0; o < v.size(); o += spc * 512) {
            last = alloc(last); if (!first) first = last;
            for (uint32_t s = 0; s < spc && o + s * 512 < v.size(); s++) { uint8_t b[512] = { 0 }; size_t n = v.size() - o - s * 512; memcpy(b, &v[o + s * 512], n < 512 ? n : 512); wr(lba(last) + s, b); }
        }
        return first;
    }
    void create(const std::string &p, const Bytes &v) { uint32_t c = store(v); enter(p, c, (uint32_t)v.size(), false); }
    void mkdir(const std::string &p)
    {
        uint32_t c = alloc(0); uint8_t b[512] = { 0 }; for (uint32_t s = 1; s < spc; s++) wr(lba(c) + s, b);
        memcpy(b, ".          \x10", 12); p16(b + 26, c); memcpy(b + 32, "..         \x10", 12); wr(lba(c), b);
        enter(p, c, 0, true);
    }
    void del(const std::string &p) { uint32_t d2; Ent e; if (!find(p, &d2, &e)) { err("del: no such file"); return; } leave(d2, e); if (e.first) freec(e.first); }
    void rename(const std::string &a, const std::string &b2) { uint32_t d2; Ent e; if (!find(a, &d2, &e)) { err("rename: no such file"); return; } leave(d2, e); enter(b2, e.first, e.size, e.dir); }
    void rewrite(const std::string &p, const Bytes &v) { del(p); create(p, v); }
    void poke(const std::string &p, uint32_t sec, uint8_t v) { uint32_t d2; Ent e; find(p, &d2, &e); std::vector<uint32_t> c = chain(e.first); uint8_t b[512]; memset(b, v, 512); wr(lba(c[sec / spc]) + sec % spc, b); }
};

// Everything below /nas is a share: a call costs what 4 ms a round trip and 0.9 MB/s make of it, the server can be away, hang or be late once, and a rename replaces what is there (NFS). It can refuse
// changes below one folder (deny) and deletions (nodel). On every medium a listing hides what the board's does (names that start with "." and hidden files), each write gives the file a new date, and a
// rename into a folder that is not there fails.
struct ShareFs : FakeFs {
    uint16_t clock = 0; std::string trap;                      // trap: just before the rename to this path somebody puts a file there
    void stamp(const char *p) { Meta &m = meta[lower(p)]; m.fdate = 0x5D9E; m.ftime = ++clock; }
    void put(const std::string &p, const Bytes &b) { FakeFs::put(p, b); stamp(p.c_str()); for (size_t k = p.find('/', 1); k != std::string::npos; k = p.find('/', k + 1)) dirs.insert(lower(p.substr(0, k))); }
    void wipe(const std::string &dir) { std::string d = lower(dir) + "/"; for (auto i = files.begin(); i != files.end(); ) if (!i->first.compare(0, d.size(), d)) i = files.erase(i); else ++i; for (auto i = dirs.begin(); i != dirs.end(); ) if (!(*i + "/").compare(0, d.size(), d)) i = dirs.erase(i); else ++i; }
    FakeIo *io = 0; bool away = false, hangs = false, locked = false, twins = false; uint32_t back_at = 0; int late = -1, stats = 0; std::string deny, media = "/nas"; bool nodel = false;      // media: where `late` counts
    static bool net(const char *p) { return !strncasecmp(p, "/nas", 4); }
    bool no(const char *p) const { std::string l = lower(p); return net(p) && (locked || (!deny.empty() && !l.compare(0, deny.size(), deny) && (l.size() == deny.size() || l[deny.size()] == '/'))); }
    bool up(const char *p, uint32_t ms)
    {
        if (!net(p)) return true;
        if (away && back_at && (int32_t)(io->t - back_at) >= 0) away = false;
        if (away) { io->delay_ms(hangs ? 6000 : 0); return false; }
        io->delay_ms(ms);
        return true;
    }
    struct NetFile : CoreFile {
        ShareFs *s; CoreFile *f; uint64_t block = ~0ull;
        NetFile(ShareFs *o, CoreFile *i) : s(o), f(i) { }
        ~NetFile() { delete f; }
        uint64_t size() { return f->size(); }
        bool writable() { return f->writable(); }
        bool read(uint64_t off, void *b, uint32_t n) { bool miss = off / 65536 != block; block = off / 65536; return s->up("/nas", miss ? 76 : 0) && f->read(off, b, n); }
        bool write(uint64_t off, const void *b, uint32_t n) { return s->up("/nas", n / 900 + 1) && f->write(off, b, n); }
        bool sync() { return s->up("/nas", 12) && f->sync(); }
    };
    CoreFile *open(const char *p, bool rw) { if (!up(p, 24)) return 0; CoreFile *f = FakeFs::open(p, rw && !no(p)); if (f && f->writable()) stamp(p); return f && net(p) ? new NetFile(this, f) : f; }
    int list(const char *d, FsEntry *o, int max)
    {
        if (!up(d, 45)) return -1;
        std::vector<FsEntry> v; int n, m = 0;
        for (int cap = max + 32;; cap *= 2) { v.resize(cap); n = FakeFs::list(d, v.data(), cap - 1); if (n < cap - 1) break; }
        if (n < 0) return n;
        if (twins && !strcasecmp(d, "/nas/next")) { memset(&v[n], 0, sizeof(v[n])); snprintf(v[n].name, sizeof(v[n].name), "tbblue.FW"); v[n++].size = 5; }
        for (int i = 0; i < n && m < max; i++) if (v[i].name[0] != '.' && !(v[i].attr & FS_ATTR_HIDDEN)) o[m++] = v[i];
        return m;
    }
    bool stat(const char *p, uint64_t *z, bool *d) { if (!up(p, 8)) return false; if (!strncasecmp(p, media.c_str(), media.size()) && stats++ == late) { io->delay_ms(net(p) ? 6000 : 0); return false; } return FakeFs::stat(p, z, d); }
    bool free_bytes(const char *p, uint64_t *o) { return up(p, 4) && FakeFs::free_bytes(p, o); }
    bool writable(const char *p) { return !(locked && net(p)); }
    bool mkdir(const char *p) { return up(p, 12) && !(no(p) && !is_dir(p)) && FakeFs::mkdir(p); }
    bool save(const char *p, const void *b, uint32_t n) { return up(p, 30) && !no(p) && FakeFs::save(p, b, n) && (stamp(p), true); }
    bool remove(const char *p) { return up(p, 12) && !no(p) && !(nodel && net(p)) && FakeFs::remove(p); }
    bool rename(const char *a, const char *b) { if (!trap.empty() && lower(b) == trap) { trap = ""; put(b, pat(77, 9)); return false; } if (!up(a, 12) || no(a) || no(b) || !is_dir(std::string(b, strrchr(b, '/')).c_str())) return false; if (net(b) && has(b) && has(a)) { files.erase(lower(b)); names.erase(lower(b)); }
        if (!FakeFs::rename(a, b)) return false;
        const std::string f = lower(a) + "/", t = lower(b) + "/"; std::map<std::string, Meta> m;                      // what is in a folder keeps its dates
        for (auto &x : meta) m[x.first.compare(0, f.size(), f) ? x.first : t + x.first.substr(f.size())] = x.second;
        meta.swap(m);
        return true;
    }
};

struct Rig {
    ShareFs fs; FakeIo io; CoreFile *d; char msg[200];
    Rig() : d(0) { msg[0] = 0; fs.io = &io; fs.put("/SD/readme", Bytes(3)); }
    bool mount(const char *dir = "/usb0/next", uint64_t want = 256u << 20)
    {
        const FolderHdApi *a = fatcard_table();
        d = a->mount(&fs, &io, 0, dir, want, a->max_cylinders(1ull << 40), msg, sizeof(msg));
        fatcard_machine_started();
        return d != 0;
    }
    void eject() { if (d) fatcard_table()->unmount(d); d = 0; }
    Tree host(const std::string &dir = "/usb0/next/")
    {
        Tree t;
        for (auto &f : fs.files) if (!f.first.compare(0, dir.size(), dir)) t[f.first.substr(dir.size())] = f.second;
        return t;
    }
    ~Rig() { eject(); }
};
static std::string low(std::string s) { for (char &c : s) if (c >= 'A' && c <= 'Z') c += 32; return s; }
static Tree files_of(const Tree &t) { Tree o; for (auto &x : t) if (x.first.back() != '/') o[low(x.first)] = x.second; return o; }
static bool same(const Tree &a, const Tree &b, const char *w)
{
    if (a == b) return true;
    for (auto &x : a) if (!b.count(x.first)) printf("%s: only on the left: %s\n", w, x.first.c_str()); else if (b.at(x.first) != x.second) printf("%s: differs: %s (%u, %u bytes)\n", w, x.first.c_str(), (unsigned)x.second.size(), (unsigned)b.at(x.first).size());
    for (auto &x : b) if (!a.count(x.first)) printf("%s: only on the right: %s\n", w, x.first.c_str());
    return false;
}
static void fill(ShareFs &fs, const std::string &m = "/usb0")
{
    fs.put(m + "/next/TBBLUE.FW", pat(9000, 1));
    fs.put(m + "/next/machines/next/config.ini", pat(900, 2));
    fs.put(m + "/next/games/Jet Pack (made up) [48K].tap", pat(9500, 3));
    fs.put(m + "/next/games/jet pack (made up) 2.tap", pat(4096, 4));
    fs.put(m + "/next/games/a.b.c.sna", pat(4097, 5));
    fs.put(m + "/next/games/big.nex", pat(70000, 6));
    fs.put(m + "/next/empty.txt", Bytes());
    fs.put(m + "/next/dot/ls", pat(1, 7));
    fs.put(m + "/next/\xC3\x9C" "bersicht.txt", pat(513, 8));
    fs.put(m + "/next/._ls", pat(100, 9));
    fs.put(m + "/next/.DS_Store", pat(100, 10));
    fs.put(m + "/other/keep.bin", pat(1000, 11));
    fs.dirs.insert(m + "/next/nothing"); fs.names[m + "/next/nothing"] = m + "/next/nothing";
}
static Tree shown(const Tree &h) { Tree t = h; t.erase("._ls"); t.erase(".ds_store"); return t; }
static void dump(CoreFile *d, const char *name)
{
    const char *dir = getenv("FATCARD_DUMP");
    if (!dir) return;
    FILE *f = fopen((std::string(dir) + "/" + name).c_str(), "wb");
    static uint8_t b[65536], z[65536];
    for (uint64_t o = 0; f && o < d->size(); o += sizeof(b)) { d->read(o, b, sizeof(b)); if (memcmp(b, z, sizeof(b)) || o + sizeof(b) >= d->size()) { fseeko(f, (off_t)o, SEEK_SET); fwrite(b, 1, sizeof(b), f); } }
    if (f) fclose(f);
}

static void s1_mount_and_read()
{
    Rig r; fill(r.fs);
    r.fs.read_budget = 0;                                     // not one file may be read by the mount
    CHECK(r.mount());
    r.fs.read_budget = -1;
    CHECK_EQ(fatcard_stats(r.d)->entries, 14);
    Fat f(r.d);
    Tree t = f.tree();
    CHECK(same(files_of(t), shown(r.host()), "S1"));
    CHECK(t.count("nothing/") && t.count("machines/next/"));
    CHECK_EQ(f.errors, 0);
    dump(r.d, "s1.img");
    printf("S1: %u objects, card %u MB, index %u bytes\n", fatcard_stats(r.d)->entries, fatcard_stats(r.d)->mb, fatcard_stats(r.d)->index_bytes);
}

static void s2_limits()
{
    Rig r;
    for (int i = 0; i < 8193; i++) { char p[60]; snprintf(p, sizeof(p), "/usb0/next/d%d/f%d.bin", i / 1000, i); r.fs.put(p, Bytes(1)); }
    CHECK(!r.mount());
    CHECK(strstr(r.msg, "more than") != 0);
    printf("S2: %s\n", r.msg);
    Rig q; fill(q.fs);
    std::string lng(200, 'x');
    q.fs.put("/usb0/next/" + lng + ".tap", pat(10, 1));
    std::string l60(60, 'y');
    q.fs.put("/usb0/next/" + l60 + ".tap", pat(10, 2));
    q.fs.put("/usb0/next/huge.bin", pat(10, 3)); q.fs.size_unknown.insert("/usb0/next/huge.bin");      // listed with a size above 4 GB
    CHECK(q.mount());
    FolderHdInfo in; fatcard_table()->info(q.d, &in);
    CHECK(strstr(in.report, "1 with a name that is too long") != 0);
    CHECK(strstr(in.report, "1 of 4 GB and more") != 0);
    Fat f(q.d); Tree t = f.tree();
    CHECK(t.count(l60 + ".tap") && !t.count(lng + ".tap") && !t.count("huge.bin"));   // 56 to 126 characters are fine
    q.eject();
    struct NoFree : FakeFs { bool free_bytes(const char *, uint64_t *) { return false; } } net;     // an FTP folder tells no free space
    net.put("/ftp/x/a", pat(1, 1));
    char m[200];
    CHECK(!fatcard_table()->mount(&net, &q.io, 0, "/ftp/x", 1u << 30, 4096, m, sizeof(m)) && strstr(m, "FTP"));
}

// The size as the menu hands it over: the table of the SDK's folderhd_parse_gb. A folder that is too wide; a save after the largest mount finds its memory (the reserve is there again).
static void s12_size_and_memory()
{
    struct { const char *t; bool ok; uint64_t mb; } v[] = { { "", true, 1024 }, { "2", true, 2048 }, { "0.5", true, 512 }, { "0,25", true, 256 }, { ".5", true, 512 }, { "1.", true, 1024 },
        { "1.2599", true, 1280 }, { "0", true, 0 }, { ".", false, 0 }, { "1 GB", false, 0 }, { "-1", false, 0 }, { "1000001", false, 0 } };
    for (auto &x : v) {
        uint64_t o = 0;
        CHECK_EQ(fatcard_table()->parse_gb(x.t, 1ull << 30, &o), x.ok);
        if (x.ok) CHECK_EQ(o >> 20, x.mb);
    }
    Rig w;
    for (int i = 0; i < 4097; i++) { char p[60]; snprintf(p, sizeof(p), "/usb0/next/f%d.bin", i); w.fs.put(p, Bytes(1)); }
    CHECK(!w.mount() && strstr(w.msg, "more than 4096 entries"));
    Rig r;
    for (int i = 0; i < 8180; i++) { char p[80]; snprintf(p, sizeof(p), "/usb0/next/d%d/a made up file number %d.bin", i / 2045, i); r.fs.put(p, Bytes(1)); }
    CHECK(r.mount());
    { Fat f(r.d); f.create("one.bin", pat(100, 1)); }
    CHECK(r.d->sync());
    CHECK(r.host()["one.bin"] == pat(100, 1));
    const FcStats *s = fatcard_stats(r.d);
    CHECK_EQ(s->failed, 0);
    printf("S12: %u objects, index and names %u KB\n", s->entries, s->index_bytes >> 10);
}

static void machine_session(Fat &f)
{
    f.create("saves.dat", pat(3000, 20));
    f.rewrite("machines/next/config.ini", pat(1200, 21));      // first fit: it takes clusters that were just let go
    f.del("games/a.b.c.sna");
    f.create("games/new level.tap", pat(20000, 22));
    f.rename("games/jet pack (made up) 2.tap", "dot/moved name.tap");
    f.mkdir("made"); f.mkdir("made/deep"); f.create("made/deep/x.bin", pat(5000, 23));
    f.del("nothing");
    f.poke("games/big.nex", 100, 0xAB);                        // in place, 512 bytes of 70000
    f.rename("dot/ls", "dot/ls2"); f.create("dot/ls", pat(77, 24));        // a name changes hands
    f.del("empty.txt");
    f.create("zero.txt", Bytes());
}

static int idle(Rig &r, uint32_t ms) { int n = 0; for (uint32_t t0 = r.io.t; r.io.t - t0 < ms; n++) { if (!fatcard_table()->idle_slice(r.d)) break; r.io.delay_ms(5); } return n; }
static bool noticed(const char *w) { bool hit = false; while (const char *t = fatcard_notice()) { printf("told: %s\n", t); hit = hit || strstr(t, w); } return hit; }
static void machine_session(Fat &f);

static void s3_share()
{
    const uint32_t hold = 2684;                                             // zxn_sd.v: 2^28 clocks of 100 MHz
    while (fatcard_notice()) { }
    {   // read, write and save as on a stick; the scratch file is on the SD card; no block is later than the machine is held, also while a journal is carried out
        Rig r; fill(r.fs, "/nas"); r.fs.twins = true; r.fs.put("/nas/next/what?.txt", pat(9, 9));
        CHECK(r.mount("/nas/next"));
        FolderHdInfo in; fatcard_table()->info(r.d, &in);
        CHECK(in.host_writable && strstr(in.report, "1 with a name FAT cannot hold") && strstr(in.report, "1 named twice but for the case"));
        Fat f(r.d); Tree h = shown(r.host("/nas/next/")); h.erase("what?.txt");
        uint32_t worst = 0, t0;
        CHECK(same(files_of(f.tree()), h, "S3")); CHECK_EQ(f.errors, 0);
        machine_session(f);
        for (int i = 0; i < 12; i++) { char n[20]; snprintf(n, sizeof(n), "n%d.bin", i); f.create(n, pat(3000, i)); }
        bool sd = false, nas = false;
        for (auto &x : r.fs.files) { sd = sd || !x.first.compare(0, 24, "/sd/trx64/card0/scratch1") || x.first.find("/sd/trx64/card0/scratch") == 0; nas = nas || x.first.find("/nas/trx64/card0/scratch") == 0; }
        CHECK(sd && !nas);
        Tree want = files_of(f.tree());
        Fat::Ent e; uint32_t dir; CHECK(f.find("TBBLUE.FW", &dir, &e) || f.find("n1.bin", &dir, &e));
        for (int i = 0; i < 4000; i++) {
            bool more = fatcard_table()->idle_slice(r.d);
            uint8_t b[512]; t0 = r.io.t; CHECK(r.d->read((uint64_t)f.lba(f.find("games/big.nex", &dir, &e) ? e.first : 2) * 512, b, 512));
            if (r.io.t - t0 > worst) worst = r.io.t - t0;
            r.io.delay_ms(5);
            if (!more && !fatcard_table()->dirty(r.d)) break;
        }
        h = shown(r.host("/nas/next/")); h.erase("what?.txt");
        CHECK(same(want, h, "S3 saved"));
        printf("S3: a share: the longest a read waited while a save ran: %u ms (the machine is held for %u)\n", worst, hold);
        CHECK(worst < hold);
        CHECK(!noticed("not"));
    }
    {   // a server that is late once, at every place of a save: nothing is skipped, replaced or lost
        int runs = 0;
        for (int k = 0; k < 400; k++, runs++) {
            Rig r; fill(r.fs, "/nas"); CHECK(r.mount("/nas/next"));
            Fat f(r.d); f.rewrite("machines/next/config.ini", pat(1000, 40)); f.rename("games/a.b.c.sna", "dot/moved.sna"); f.del("dot/ls"); f.create("new.bin", pat(5000, 41));
            Tree want = files_of(f.tree());
            r.fs.stats = 0; r.fs.late = k;
            for (int i = 0; i < 9 && fatcard_table()->dirty(r.d); i++) { idle(r, 60000); r.io.delay_ms(FC_RETRY_SLOW_MS + 1); }
            CHECK(!fatcard_table()->dirty(r.d));
            bool hit = r.fs.stats > k;
            CHECK(same(want, shown(r.host("/nas/next/")), "S3 late"));
            if (!hit) break;
        }
        while (fatcard_notice()) { }
        printf("S3: late once at each of %d looks for a file: the folder is always the card\n", runs);
        CHECK(runs > 10 && runs < 400);
    }
    {   // the same when somebody has put a file where the save is about to put its own: theirs stays
        for (int k = 0; k < 12; k++) {
            Rig r; fill(r.fs, "/nas"); CHECK(r.mount("/nas/next"));
            Fat f(r.d); f.create("new.bin", pat(5000, 41)); const Bytes &j = r.fs.files["/nas/trx64/card0/journal"];
            for (int i = 0; i < 999 && (j.size() < 512 || !j[0]); i++) { fatcard_table()->idle_slice(r.d); r.io.t++; }
            CHECK(j.size() > 512 && j[0]);
            const bool before = !r.fs.has("/nas/next/new.bin");
            if (before) r.fs.put("/nas/next/new.bin", pat(99, 98));
            r.fs.stats = 0; r.fs.late = k;
            for (int i = 0; i < 9 && fatcard_table()->dirty(r.d); i++) { idle(r, 60000); r.io.delay_ms(FC_RETRY_SLOW_MS + 1); }
            CHECK(before && r.host("/nas/next/")["new.bin"] == pat(99, 98)); CHECK(r.host("/nas/next/")["new~card1.bin"] == pat(5000, 41));
        }
        while (fatcard_notice()) { }
    }
    {   // cut off at every seventh change: the old folder, the new one, or on the way with only the deletion to come
        int cuts = 0;
        for (int n = 0; n < 400; n += 7, cuts++) {
            Rig r; fill(r.fs, "/nas"); CHECK(r.mount("/nas/next"));
            Fat f(r.d); f.rewrite("machines/next/config.ini", pat(1000, 40)); f.create("new.bin", pat(5000, 41));
            Tree was = shown(r.host("/nas/next/")), want = files_of(f.tree());
            r.fs.mut_budget = n; r.fs.budget_mode = 1;
            bool ok = r.d->sync();
            r.d = 0; r.fs.mut_budget = -1; r.fs.gone = false;                // the power: the card's object is forgotten
            CHECK(r.mount("/nas/next"));
            Tree now = shown(r.host("/nas/next/"));
            CHECK(now == was || now == want); CHECK(!ok || now == want);
            if (ok) break;
        }
        while (fatcard_notice()) { }
        CHECK(cuts > 1);
    }
    {   // away for 1.5 s: the read waits and nobody notices; then away for good: the card counts as gone, what was written waits and is saved when the server is back
        Rig r; fill(r.fs, "/nas"); CHECK(r.mount("/nas/next"));
        Fat f(r.d); Fat::Ent e; uint32_t dir; uint8_t b[512]; CHECK(f.find("games/big.nex", &dir, &e));
        r.fs.away = true; r.fs.back_at = r.io.t + 1500;
        uint32_t t0 = r.io.t;
        CHECK(r.d->read((uint64_t)f.lba(e.first) * 512, b, 512) && !memcmp(b, pat(512, 6).data(), 512)); CHECK(!fatcard_gone() && r.io.t - t0 < hold); CHECK(!fatcard_notice());
        f.create("late.bin", pat(5000, 42));
        r.fs.away = r.fs.hangs = true; r.fs.back_at = 0;
        idle(r, 20000);                                                     // each call to the server hangs for 6 s; the save fails at the second
        CHECK(fatcard_table()->dirty(r.d)); CHECK(noticed("do not switch off"));
        r.io.delay_ms(10000); t0 = r.io.t; fatcard_table()->idle_slice(r.d);
        CHECK_EQ(r.io.t, t0);                                               // no new try for 30 s: each stops the menu
        r.io.delay_ms(20001); t0 = r.io.t; fatcard_table()->idle_slice(r.d);
        CHECK(r.io.t > t0 && r.io.t - t0 <= 12000);                         // two calls that hang at most
        CHECK(!r.d->read((uint64_t)f.lba(e.first) * 512 + 65536, b, 512)); CHECK(fatcard_gone()); CHECK(noticed("does not answer"));
        CHECK(!r.d->write((uint64_t)f.lba(e.first) * 512, b, 512));
        CHECK(!r.d->sync());                                                // the eject is refused: the write is still here
        r.fs.away = false; r.io.delay_ms(FC_RETRY_SLOW_MS + 1);
        idle(r, 60000);
        CHECK(!fatcard_table()->dirty(r.d)); CHECK(noticed("is saved on nas. Mount the folder again")); CHECK(r.host("/nas/next/")["late.bin"] == pat(5000, 42)); CHECK(r.host("/nas/next/")["games/big.nex"] == pat(70000, 6));
        r.eject(); CHECK(!fatcard_gone());
        r.fs.away = true; CHECK(!r.mount("/nas/next") && strstr(r.msg, "nas does not answer"));
    }
    {   // a drive that is set to read only: told at the mount, readable, and nothing on it changes
        Rig r; fill(r.fs, "/nas"); r.fs.locked = true; auto was = r.fs.files;
        CHECK(r.mount("/nas/next")); CHECK(noticed("cannot be written"));
        FolderHdInfo in; fatcard_table()->info(r.d, &in); CHECK(!in.host_writable);
        Fat f(r.d); CHECK(same(files_of(f.tree()), shown(r.host("/nas/next/")), "S3 read only"));
        f.create("x.bin", pat(100, 1)); r.d->sync(); r.eject();
        CHECK(r.fs.files == was); while (fatcard_notice()) { }
    }
}

static void s4_write_back()
{
    Rig r; fill(r.fs);
    CHECK(r.mount());
    Tree before = r.host();
    Fat f(r.d);
    machine_session(f);
    CHECK(same(before, r.host(), "S4 before the fold-back"));  // nothing has touched the folder
    Tree view = f.tree();
    CHECK(fatcard_table()->dirty(r.d));
    CHECK(r.d->sync());
    CHECK(!fatcard_table()->dirty(r.d));
    CHECK(same(files_of(view), shown(r.host()), "S4"));
    CHECK(same(files_of(f.tree()), files_of(view), "S4 the card after"));
    CHECK(!r.fs.dirs.count("/usb0/next/nothing"));
    const FcStats *s = fatcard_stats(r.d);
    printf("S4: created %u replaced %u moved %u deleted %u, conflicts %u, %u batches\n", s->created, s->replaced, s->moved, s->deleted, s->conflicts, s->runs_done);
    CHECK_EQ(s->replaced, 3); CHECK_EQ(s->conflicts, 0);
    CHECK(r.fs.files["/usb0/next/._ls"] == pat(100, 9) && r.fs.files["/usb0/other/keep.bin"] == pat(1000, 11));
    f.create("again.bin", pat(9000, 30)); f.del("saves.dat"); f.rewrite("made/deep/x.bin", pat(6000, 31)); f.rename("made", "made2");     // a second round on objects the machine made
    CHECK(r.d->sync());
    view = files_of(f.tree());
    CHECK(same(view, shown(r.host()), "S4 round 2"));
    CHECK_EQ(f.errors, 0);
    dump(r.d, "s4.img");
    r.eject();
    CHECK(r.mount());
    Fat g(r.d);
    CHECK(same(files_of(g.tree()), view, "S4 mounted again"));
    CHECK_EQ(g.errors, 0);
    int left = 0; for (auto &x : r.fs.files) if (x.first.find("/trx64/card0/") != std::string::npos && x.first.find("scratch") == std::string::npos && x.first.find("journal") == std::string::npos) left++;
    CHECK_EQ(left, 0);
}

static void s5_power_cut()
{
    int cuts = 0, replays = 0;
    for (int mode = 0; mode < 2; mode++) for (int n = 0; n < 400; n++) {
        Rig r; fill(r.fs);
        CHECK(r.mount());
        Tree before = shown(r.host());
        { Fat f(r.d); machine_session(f); }
        Tree after; { Fat f(r.d); after = files_of(f.tree()); }
        r.fs.budget_mode = mode; r.fs.mut_budget = n;
        bool ok = r.d->sync();
        // the power goes: the card's object is forgotten, not ejected
        CoreFile *dead = r.d; r.d = 0; (void)dead;
        r.fs.mut_budget = -1; r.fs.gone = false;
        const bool again = r.mount();
        CHECK(again);
        if (!again) { if (ok) break; continue; }
        Tree now = shown(r.host());
        // what is only deleted goes in a batch of its own, after everything new is in place: between the two the folder is the new one and still has the deleted file
        Tree mid = after; mid["empty.txt"] = Bytes();
        bool old_ = now == before, new_ = now == after || now == mid;
        if (!old_ && !new_) { printf("S5 mode %d cut %d: neither the old nor the new folder\n", mode, n); same(before, now, "to old"); same(after, now, "to new"); }
        CHECK(old_ || new_);
        CHECK(!ok || now == after);
        if (fatcard_stats(r.d)->replayed) replays++;
        Fat g(r.d); CHECK(same(files_of(g.tree()), now, "S5 card")); CHECK_EQ(g.errors, 0);
        cuts++;
        if (ok) break;
    }
    printf("S5: %d cuts, every folder is the old one or the new one (a deletion may still be to come), %d finished from the journal\n", cuts, replays);
    CHECK(replays > 10);
}

static void s6_outside()
{
    Rig r; fill(r.fs);
    CHECK(r.mount());
    Fat f(r.d);
    f.rewrite("machines/next/config.ini", pat(1000, 40)); f.del("dot/ls"); f.create("note.txt", pat(50, 41)); f.del("games/a.b.c.sna");
    r.fs.put("/usb0/next/machines/next/config.ini", pat(901, 50));          // changed outside, another size
    r.fs.put("/usb0/next/dot/ls", pat(3, 51));                             // the machine deletes what was changed outside
    r.fs.put("/usb0/next/note.txt", pat(60, 52));                          // a new file of the same name
    CHECK(r.d->sync());
    Tree h = r.host();
    CHECK(h["machines/next/config.ini"] == pat(901, 50)); CHECK(h["machines/next/config~card1.ini"] == pat(1000, 40));
    CHECK(h["dot/ls"] == pat(3, 51)); CHECK(h["note.txt"] == pat(60, 52)); CHECK(h["note~card1.txt"] == pat(50, 41)); CHECK(!h.count("games/a.b.c.sna"));
    f.rewrite("note.txt", pat(55, 42)); CHECK(r.d->sync());
    h = r.host(); CHECK(h["note~card1.txt"] == pat(55, 42) && h["note.txt"] == pat(60, 52));
    int lines = 0; while (const char *t = fatcard_notice()) { printf("S6: %s\n", t); lines++; }
    CHECK(lines >= 2);
}

static void s7_medium_full()
{
    Rig r; fill(r.fs);
    CHECK(r.mount());
    Tree before = r.host();
    Fat f(r.d);
    r.fs.mut_budget = 30;                                                   // full in the middle of a file
    f.create("large.bin", pat(100000, 60));
    CHECK(r.d->sync() == false || same(before, r.host(), "S7"));
    CHECK(same(before, r.host(), "S7 folder"));
    r.fs.mut_budget = -1;                                                   // there is room again: what was lost is not written as if it were whole
    r.d->sync();
    Tree h = r.host(); h.erase("large.bin");
    CHECK(same(before, h, "S7 later")); CHECK(!r.host().count("large.bin"));
    bool told = false; while (const char *t = fatcard_notice()) { printf("S7: %s\n", t); told = true; }
    CHECK(told);
    f.create("small.bin", pat(100, 61)); f.del("dot/ls"); CHECK(r.d->sync());
    CHECK(r.host().count("small.bin") == 1);                                // good objects still get through, and nothing is deleted from a card in doubt
    CHECK(r.host().count("dot/ls") == 1);
}

static void s8_damaged_card()
{
    for (int kind = 0; kind < 5; kind++) {
        Rig r; fill(r.fs);
        CHECK(r.mount());
        Tree before = r.host();
        Fat f(r.d); uint32_t dir; Fat::Ent e; uint8_t z[512];
        memset(z, kind == 1 ? 0xF6 : 0, sizeof(z));
        if (kind < 2) { f.find("games/big.nex", &dir, &e); f.wr(f.lba(dir), z); }                       // a directory sector wiped or filled
        if (kind == 2) { f.find("games/big.nex", &dir, &e); f.leave(dir, e); }                          // an entry gone, its clusters still in use
        if (kind == 3) { f.find("games/big.nex", &dir, &e); Fat::Ent x; uint32_t d2; f.find("TBBLUE.FW", &d2, &x); f.link(e.first, x.first); }     // two files share clusters
        if (kind == 4) for (uint32_t s = 0; s < 4; s++) f.wr(f.root == 2 ? f.lba(2) + s : 0, z);         // the root wiped
        CHECK(r.d->sync());
        CHECK(same(before, r.host(), "S8"));
        CHECK(fatcard_notice() != 0); while (fatcard_notice()) { }
    }
    printf("S8: five kinds of damage, no file of the folder touched\n");
}

static void s9_idle_slices()
{
    Rig r; fill(r.fs);
    CHECK(r.mount());
    r.fs.write_ms = 5; r.fs.tick_arg = &r.io;
    static uint32_t us; us = 0;
    r.fs.tick = [](void *a, uint32_t u) { us += u; ((FakeIo *)a)->t += us / 1000; us %= 1000; };
    Fat f(r.d);
    Bytes big = pat(3u << 20, 70);
    f.create("big2.bin", big);
    for (int i = 0; i < 150; i++) { char n[20]; snprintf(n, sizeof(n), "many%d.bin", i); f.create(n, pat(700, 100 + i)); }
    int slices = 0; uint32_t worst = 0;
    while (slices < 100000) {
        uint32_t t0 = r.io.t; bool more = fatcard_table()->idle_slice(r.d); if (r.io.t - t0 > worst) worst = r.io.t - t0;
        slices++;
        if (slices == 3) f.poke("big2.bin", 1, 0x11);                       // a write in the middle: the run starts over
        if (!more) break;
        r.io.t++;
    }
    CHECK(worst <= FC_SLICE_MS + 5);
    CHECK(same(files_of(f.tree()), shown(r.host()), "S9"));
    printf("S9: 3 MB and 150 files in %d slices, the longest %u ms, %u batches, %u runs dropped by a write\n", slices, worst, fatcard_stats(r.d)->runs_done, fatcard_stats(r.d)->aborted);
    CHECK(fatcard_stats(r.d)->aborted >= 1);
}

static void s10_read_during_apply()
{
    Rig r; fill(r.fs);
    CHECK(r.mount());
    Fat f(r.d);
    Tree want = files_of(f.tree());
    f.rename("games/big.nex", "dot/big.nex"); want["dot/big.nex"] = want["games/big.nex"]; want.erase("games/big.nex");
    f.del("TBBLUE.FW"); want.erase("tbblue.fw"); f.create("over.bin", pat(60000, 80)); want["over.bin"] = pat(60000, 80);      // over.bin takes TBBLUE.FW's clusters
    for (int i = 0; i < 5000; i++) { bool more = fatcard_table()->idle_slice(r.d); CHECK(same(files_of(f.tree()), want, "S10")); r.io.t += 30; if (!more) break; }
    CHECK(same(want, shown(r.host()), "S10 folder"));
    CHECK_EQ(f.errors, 0);
}

// Clusters change their owner without being written: the machine joins one file to another by the FAT alone, then uses the file's new content after the old file is gone from the folder.
static void s11_clusters_change_hands()
{
    Rig r; fill(r.fs);
    CHECK(r.mount());
    Fat f(r.d);
    uint32_t cb = f.spc * 512, d1, d2; Fat::Ent a, b; uint8_t e[32];
    r.fs.put("/usb0/next/x", Bytes());
    f.find("games/jet pack (made up) 2.tap", &d1, &a);                      // 4096 bytes: whole clusters
    f.find("games/a.b.c.sna", &d2, &b);
    CHECK_EQ(a.size % cb, 0);
    f.link(f.chain(a.first).back(), b.first);
    f.leave(d2, b);
    memcpy(e, a.raw, 32); p32(e + 28, a.size + b.size); f.slot_rw(d1, a.slot + a.n - 1, e, true);
    Bytes want = pat(4096, 4), tail = pat(4097, 5); want.insert(want.end(), tail.begin(), tail.end());
    for (int round = 0; round < 2; round++) {
        CHECK(f.tree()["games/jet pack (made up) 2.tap"] == want);
        CHECK(r.d->sync());
        CHECK(r.host()["games/jet pack (made up) 2.tap"] == want); CHECK(!r.host().count("games/a.b.c.sna"));
        CHECK(f.tree()["games/jet pack (made up) 2.tap"] == want);
        f.poke("games/jet pack (made up) 2.tap", 1, 0x77); memset(&want[512], 0x77, 512);
    }
}

static const char *const WORK = "/usb0/trx64/card0/";
static int work_left(Rig &r, const std::string &w = WORK)
{
    int n = 0;
    for (auto &x : r.fs.files) if (!x.first.compare(0, w.size(), w) && x.first.find("scratch") == std::string::npos && x.first.find("journal") == std::string::npos) n++;
    return n;
}
static void drain(void) { while (fatcard_notice()) { } }

// A driver that puts a new entry into the hole of a deleted one: the new file comes before the renamed old one in the folder. The same for folders. And a file whose cluster has a new owner.
static void s13_new_entry_first()
{
    Rig r; fill(r.fs); CHECK(r.mount());
    Fat f(r.d);
    f.rename("games/a.b.c.sna", "games/a.b.c.BAK"); f.rename("dot", "dot.old");
    f.reuse = true;
    f.create("games/a.b.c.sna", pat(4500, 90)); f.mkdir("dot"); f.create("dot/ls", pat(20, 91));
    std::vector<Fat::Ent> l; { uint32_t dir; Fat::Ent e; CHECK(f.find("games/a.b.c.BAK", &dir, &e)); l = f.list(dir); }
    int neu = -1, old = -1; for (size_t i = 0; i < l.size(); i++) { if (l[i].name == "a.b.c.sna") neu = (int)i; if (l[i].name == "a.b.c.BAK") old = (int)i; }
    CHECK(neu >= 0 && neu < old);
    Tree want = files_of(f.tree());
    CHECK(r.d->sync()); CHECK(same(want, shown(r.host()), "S13"));
    CHECK(r.host()["games/a.b.c.bak"] == pat(4097, 5)); CHECK(r.host()["dot.old/ls"] == pat(1, 7));
    CHECK_EQ(fatcard_stats(r.d)->conflicts, 0); CHECK_EQ(f.errors, 0);
    // the old clusters of a rewritten file belong to another file now, and the file was changed outside: the outside one stays, also at the next save
    Rig q; fill(q.fs); CHECK(q.mount());
    Fat g(q.d); drain();
    g.del("TBBLUE.FW"); g.del("machines/next/config.ini"); g.create("big.bin", pat(40000, 92)); g.create("machines/next/config.ini", pat(1000, 93));
    q.fs.put("/usb0/next/machines/next/config.ini", pat(1000, 94));
    CHECK(q.d->sync());
    CHECK(q.host()["machines/next/config.ini"] == pat(1000, 94)); CHECK(q.host()["machines/next/config~card1.ini"] == pat(1000, 93)); CHECK(q.host()["big.bin"] == pat(40000, 92));
    g.rewrite("machines/next/config.ini", pat(1000, 95)); CHECK(q.d->sync());
    CHECK(q.host()["machines/next/config.ini"] == pat(1000, 94)); CHECK(q.host()["machines/next/config~card1.ini"] == pat(1000, 95));
    drain();
}

// The journal at a mount: only one that was never committed or is finished lets the work folder be cleaned.
static void s14_damaged_journal()
{
    const std::string j = std::string(WORK) + "journal";
    std::map<std::string, Bytes> files; std::map<std::string, FakeFs::Meta> meta; Tree after; int found = 0;
    for (int n = 0; n < 400 && !found; n++) {                                // the first cut that leaves a committed journal with a file on its way
        Rig r; fill(r.fs); CHECK(r.mount());
        Fat f(r.d); f.rewrite("machines/next/config.ini", pat(1000, 40)); f.create("new.bin", pat(5000, 41)); after = files_of(f.tree());
        r.fs.budget_mode = 1; r.fs.mut_budget = n; r.d->sync(); r.d = 0;
        Bytes &h = r.fs.files[j];
        if (h.size() > 512 && !memcmp(h.data(), "TRXCARD2", 8) && g32(&h[24]) == 1) { files = r.fs.files; meta = r.fs.meta; found = 1; }
    }
    CHECK(found);
    auto run = [&](const char *w, void (*harm)(Bytes &), bool ok) {
        Rig r; fill(r.fs); r.fs.files = files; r.fs.meta = meta; harm(r.fs.files[j]);
        auto was = r.fs.files; bool m = r.mount();
        CHECK_EQ(m, ok);
        if (!ok) { CHECK(strstr(r.msg, "usb0/trx64/card0") != 0); CHECK(r.fs.files == was); printf("S14: %s: %s\n", w, r.msg); }
    };
    run("magic", [](Bytes &h) { h[0] ^= 1; }, false);
    run("counts", [](Bytes &h) { h[8] ^= 1; }, false);
    run("done", [](Bytes &h) { h[24] = 0xEE; }, false);
    run("list", [](Bytes &h) { h[520] ^= 1; }, false);
    run("cut off", [](Bytes &h) { h.resize(600); }, false);
    run("zeros", [](Bytes &h) { memset(h.data(), 0, 512); }, true);
    run("short", [](Bytes &h) { h.resize(100); }, true);
    run("finished", [](Bytes &h) { h[24] = h[8]; }, true);
    Rig r; fill(r.fs); r.fs.files = files; r.fs.meta = meta; CHECK(r.mount()); CHECK(same(after, shown(r.host()), "S14 finished"));
    drain();
}

// A folder with files the board's list does not show cannot be removed: it stays with them, and the save is done.
static void s15_hidden_files()
{
    Rig r; fill(r.fs);
    r.fs.put("/usb0/next/nothing/.DS_Store", pat(9, 1)); r.fs.put("/usb0/next/dot/secret.txt", pat(9, 2)); r.fs.meta["/usb0/next/dot/secret.txt"].attr = FS_ATTR_HIDDEN;
    CHECK(r.mount());
    Fat f(r.d); f.del("nothing"); f.del("dot/ls"); f.del("dot"); f.create("new.bin", pat(100, 3));
    CHECK(r.d->sync()); CHECK(!fatcard_table()->dirty(r.d));
    CHECK(r.fs.has("/usb0/next/nothing/.DS_Store") && r.fs.has("/usb0/next/dot/secret.txt")); CHECK(!r.fs.has("/usb0/next/dot/ls")); CHECK(r.fs.has("/usb0/next/new.bin"));
    f.create("later.bin", pat(100, 4)); CHECK(r.d->sync()); CHECK(r.fs.has("/usb0/next/later.bin"));
    drain();
}

// A server that answers "no".
static void s16_server_refuses()
{
    drain();
    {   // in the chosen folder: read only, told with the path; a file with the name of the test file is not touched
        Rig r; fill(r.fs, "/nas"); r.fs.deny = "/nas/next"; CHECK(r.mount("/nas/next"));
        FolderHdInfo in; fatcard_table()->info(r.d, &in); CHECK(!in.host_writable); CHECK(noticed("nas/next cannot be written, the server does not allow changes there"));
        r.eject(); r.fs.deny = ""; r.fs.put("/nas/next/trx64-write-test0.tmp", pat(5, 1)); Tree was = r.host("/nas/next/"); CHECK(r.mount("/nas/next"));
        fatcard_table()->info(r.d, &in); CHECK(in.host_writable); CHECK(same(was, r.host("/nas/next/"), "S16 the test file"));
        r.eject(); r.fs.locked = true; CHECK(r.mount("/nas/next")); CHECK(noticed("F8, Network drives"));
    }
    for (int cut = 0; cut < 2; cut++) {   // in a sub-folder: the move waits half way; the moved file can still be read; when the right is there the save is completed, at once or at the next mount
        Rig r; fill(r.fs, "/nas"); CHECK(r.mount("/nas/next"));
        Fat f(r.d); f.rename("games/a.b.c.sna", "dot/moved.sna"); f.rename("games/big.nex", "games/other.nex"); f.create("games/big.nex", pat(3000, 71));
        Tree want = files_of(f.tree());
        r.fs.deny = "/nas/next/dot";
        idle(r, 3000);
        CHECK(fatcard_table()->dirty(r.d)); CHECK(noticed("nas/next/dot/moved.sna: the server does not allow changes there. The save waits in nas/trx64/card0")); CHECK(!r.d->sync());
        CHECK(same(want, files_of(f.tree()), "S16 the card while it waits")); CHECK_EQ(f.errors, 0); CHECK(!fatcard_gone());
        if (!cut) {
            r.fs.deny = ""; for (int i = 0; i < 9 && fatcard_table()->dirty(r.d); i++) { idle(r, 20000); r.io.delay_ms(FC_RETRY_SLOW_MS + 1); }
            CHECK(!fatcard_table()->dirty(r.d)); CHECK(noticed("is saved on nas"));
        } else {
            r.d = 0; CHECK(!r.mount("/nas/next")); printf("S16: %s\n", r.msg);
            CHECK(strstr(r.msg, "nas/next/dot/moved.sna: the server does not allow changes there") && strstr(r.msg, "nas/trx64/card0") && strlen(r.msg) < 160);
            r.fs.deny = ""; CHECK(r.mount("/nas/next"));
        }
        CHECK(same(want, shown(r.host("/nas/next/")), "S16 saved")); drain();
    }
    {   // it does not let the old versions go: the new files are in place and the save is done, again and again
        Rig r; fill(r.fs, "/nas"); CHECK(r.mount("/nas/next")); r.fs.nodel = true;
        Fat f(r.d);
        for (int i = 0; i < 3; i++) { f.rewrite("machines/next/config.ini", pat(1000 + i, 60 + i)); CHECK(r.d->sync()); CHECK(r.host("/nas/next/")["machines/next/config.ini"] == pat(1000 + i, 60 + i)); }
        CHECK(work_left(r, "/nas/trx64/card0/") >= 3); CHECK_EQ(fatcard_stats(r.d)->conflicts, 0); CHECK(!noticed("not"));
        r.eject(); CHECK(r.mount("/nas/next")); CHECK(noticed("cannot be written")); CHECK(!r.fs.has("/nas/next/trx64-write-test0.tmp"));
        r.eject(); r.fs.nodel = false; CHECK(r.mount("/nas/next")); CHECK_EQ(work_left(r, "/nas/trx64/card0/"), 0);
    }
    {   // the old versions it kept do not get in the way of the next card's: their numbers are not used again
        Rig r; fill(r.fs, "/nas"); r.fs.put("/nas/trx64/card0/o0", pat(7, 7)); r.fs.deny = "/nas/trx64/card0/o0"; CHECK(r.mount("/nas/next"));
        Fat f(r.d); f.rewrite("machines/next/config.ini", pat(1000, 61)); CHECK(r.d->sync());
        CHECK(r.host("/nas/next/")["machines/next/config.ini"] == pat(1000, 61)); CHECK(!r.host("/nas/next/").count("machines/next/config~card1.ini"));
    }
    drain();
}

// On a stick: one look for a file that fails skips nothing; a medium that is full at any step and has room again leaves no work file behind, and the person is told that the save waits and that it is done.
static void s17_local_hiccups()
{
    drain();
    int runs = 0;
    for (int k = 0; k < 400; k++, runs++) {
        Rig r; fill(r.fs); r.fs.media = "/usb0"; CHECK(r.mount());
        Fat f(r.d); f.rewrite("machines/next/config.ini", pat(1000, 40)); f.rename("games/a.b.c.sna", "dot/moved.sna"); f.del("dot/ls"); f.create("new.bin", pat(5000, 41));
        Tree want = files_of(f.tree());
        r.fs.stats = 0; r.fs.late = k;
        for (int i = 0; i < 9 && fatcard_table()->dirty(r.d); i++) { idle(r, 60000); r.io.delay_ms(FC_RETRY_SLOW_MS + 1); }
        CHECK(!fatcard_table()->dirty(r.d)); CHECK(same(want, shown(r.host()), "S17 late"));
        if (r.fs.stats <= k) break;
    }
    CHECK(runs > 10 && runs < 400); drain();
    int full = 0, told = 0;
    for (int n = 0; n < 400; n++, full++) {
        Rig r; fill(r.fs); CHECK(r.mount()); drain();
        Fat f(r.d); f.rewrite("machines/next/config.ini", pat(1000, 40)); f.rename("games/a.b.c.sna", "dot/moved.sna"); f.create("new.bin", pat(5000, 41)); f.poke("games/big.nex", 100, 0xAB);
        Tree want = files_of(f.tree());
        r.fs.mut_budget = n; idle(r, 3000);
        bool waits = fatcard_table()->dirty(r.d);
        if (waits && noticed("does not take what was saved")) told++;
        r.fs.mut_budget = -1; r.io.delay_ms(FC_RETRY_SLOW_MS + 1); idle(r, 60000);
        CHECK(!fatcard_table()->dirty(r.d)); CHECK(same(want, shown(r.host()), "S17 full")); CHECK_EQ(work_left(r), 0);
        if (!waits) break;
        CHECK(noticed("what waited is saved on usb0"));
    }
    CHECK(full > 10 && told == full);
    printf("S17: %d looks that failed, %d steps at which the stick was full\n", runs, full);
}

// A sector the medium did not take and that is written again is not lost any more. What is in a folder that cannot be taken over is not taken over either. A file removed outside that the machine moved.
static void s18_small_things()
{
    drain();
    {
        Rig r; fill(r.fs); CHECK(r.mount());
        Fat f(r.d); uint32_t dir; Fat::Ent e; CHECK(f.find("games/big.nex", &dir, &e));
        uint8_t b[1536]; memset(b, 0x5A, sizeof(b)); const uint64_t at = (uint64_t)f.lba(e.first) * 512; Bytes want = pat(70000, 6);
        r.fs.mut_budget = 0; for (int i = 0; i < 3; i++) CHECK(!r.d->write(at + i * 512, b, 512));
        r.fs.mut_budget = -1; CHECK(r.d->write(at + 512, b, 512)); memcpy(&want[512], b, 512);
        r.d->sync(); CHECK(r.host()["games/big.nex"] == pat(70000, 6));       // two of the three are still missing
        CHECK(r.d->write(at, b, 512)); CHECK(r.d->write(at + 1024, b, 512)); memcpy(&want[0], b, 512); memcpy(&want[1024], b, 512);
        drain(); f.del("dot/ls"); CHECK(r.d->sync());
        CHECK(r.host()["games/big.nex"] == want); CHECK(!r.host().count("dot/ls")); CHECK(!noticed("damaged"));
    }
    {
        Rig r; fill(r.fs); CHECK(r.mount()); Tree was = r.host();
        Fat f(r.d); f.mkdir("tbblue.fw"); f.mkdir("tbblue.fw/in"); f.create("tbblue.fw/in/x.bin", pat(700, 1)); f.create("good.bin", pat(700, 2));
        CHECK(r.d->sync()); Tree h = r.host(); CHECK(h["good.bin"] == pat(700, 2)); h.erase("good.bin"); CHECK(same(was, h, "S18 dropped folder")); CHECK(noticed("not taken over"));
    }
    {
        Rig r; fill(r.fs); CHECK(r.mount());
        Fat f(r.d); f.rename("dot/ls", "dot/ls2"); f.create("new.bin", pat(700, 2)); r.fs.files.erase("/usb0/next/dot/ls"); r.fs.dirs.insert("/usb0/next/dot");
        CHECK(r.d->sync()); CHECK(r.host()["new.bin"] == pat(700, 2)); CHECK(!r.host().count("dot/ls2"));
    }
    drain();
}

static bool in_folder(Rig &r, const Bytes &b, const std::string &dir = "/usb0/next/") { for (auto &x : r.host(dir)) if (x.second == b) return true; return false; }
static void ticks(Rig &r, int n = 9) { for (int i = 0; i < n && fatcard_table()->dirty(r.d); i++) { idle(r, 60000); r.io.delay_ms(FC_RETRY_SLOW_MS + 1); } }

// Files that somebody changes while a committed save waits: after a power cut at every step of it, and on a server that does not allow one of its changes. Theirs stay whole, the machine's are beside them.
static void s19_changed_while_it_waits()
{
    drain();
    static const char *const at[] = { "machines/next/config.ini", "dot/ls", "games/big.nex", "TBBLUE.FW" };          // rewritten, deleted, changed in one sector, renamed and rewritten
    int cuts = 0, waiting = 0;
    for (int who = 0; who < 4; who++) for (int n = 0; n < 400; n++) {
        Rig r; fill(r.fs); CHECK(r.mount()); Fat f(r.d);
        f.rewrite(at[0], pat(1000, 40)); f.del(at[1]); f.poke(at[2], 3, 0xAB); f.rename(at[3], "fw.old"); f.rewrite("fw.old", pat(5000, 41));
        Tree card = files_of(f.tree());
        r.fs.budget_mode = 1; r.fs.mut_budget = n; const bool ok = r.d->sync(); r.d = 0; r.fs.gone = false; r.fs.mut_budget = -1;
        const Bytes h = r.fs.files["/usb0/trx64/card0/journal"];
        const bool open = h.size() > 512 && !memcmp(h.data(), "TRXCARD2", 8) && g32(&h[24]) < g32(&h[8]), whole = open && !g32(&h[24]);
        const std::string p = std::string("/usb0/next/") + at[who];
        const Bytes theirs = pat(r.fs.has(p) ? r.fs.files[lower(p)].size() : 321, 99);                              // the same size: only the date tells
        std::set<std::string> saved; for (auto &x : card) if (in_folder(r, x.second)) saved.insert(x.first);            // in the folder before somebody changes it: theirs to change
        if (open) { r.fs.put(p, theirs); cuts++; waiting += whole; }
        CHECK(r.mount()); while (const char *t = fatcard_notice()) if (whole && n < 40) printf("S19: %s\n", t);
        if (open) { CHECK(r.host()[lower(at[who])] == theirs); CHECK_EQ(work_left(r), 0); }
        if (whole) for (auto &x : card) if (!saved.count(x.first)) CHECK(in_folder(r, x.second));
        if (ok) break;
    }
    printf("S19: a file changed at each of %d cuts in a save, %d of them before its first step: nothing lost\n", cuts, waiting);
    CHECK(waiting >= 4 && cuts > 40);
    for (int kind = 0; kind < 3; kind++) {
        Rig r; fill(r.fs, "/nas"); CHECK(r.mount("/nas/next")); Fat f(r.d); drain();
        f.rename("dot/ls", "dot/ls2");
        const char *const w = kind == 1 ? "games/big.nex" : "TBBLUE.FW"; const std::string full = std::string("/nas/next/") + w;
        if (kind == 1) f.poke(w, 3, 0xAB); else if (kind == 2) f.del(w); else f.rewrite(w, pat(9000, 41));
        Bytes mine = kind == 2 ? Bytes() : f.tree()[w], theirs = pat(kind == 1 ? 70000 : 9000, 98);
        r.fs.deny = "/nas/next/dot"; idle(r, 3000); CHECK(fatcard_table()->dirty(r.d)); CHECK(!noticed("card1"));
        r.fs.put(full, theirs); r.fs.deny = ""; ticks(r);
        CHECK(!fatcard_table()->dirty(r.d)); CHECK(r.host("/nas/next/")[lower(w)] == theirs); if (kind < 2) CHECK(in_folder(r, mine, "/nas/next/")); CHECK(noticed("changed outside")); CHECK(r.fs.has("/nas/next/dot/ls2"));
        if (kind < 2) {                                                     // the index knows where the machine's version is: it is read, changed and deleted there
            CHECK(f.tree()[w] == mine); f.poke(w, 2, 0x11); memset(&mine[1024], 0x11, 512); ticks(r); CHECK(in_folder(r, mine, "/nas/next/")); CHECK(r.host("/nas/next/")[lower(w)] == theirs);
            f.del(w); ticks(r); CHECK(!in_folder(r, mine, "/nas/next/")); CHECK(r.host("/nas/next/")[lower(w)] == theirs);
        }
        CHECK_EQ(f.errors, 0);
    }
    drain();
}

// The card is found in doubt only while the changes are put together: nothing is deleted.
static void s20_doubt_found_late()
{
    Rig r; fill(r.fs); CHECK(r.mount()); Fat f(r.d); Tree was = r.host(); drain();
    f.mkdir("dot"); f.create("dot/copy.sna", pat(4097, 5)); f.del("games/a.b.c.sna");         // a second folder "dot", and a file moved into it by copy and delete
    CHECK(r.d->sync()); CHECK(same(was, r.host(), "S20")); CHECK(noticed("not taken over"));
}

// A folder with many files is deleted and made again in one save; the time of the longest step on the way.
static void s21_full_folder()
{
    for (int k : { 200, 300, 4000 }) {
        Rig r; fill(r.fs); char p[60];
        for (int i = 0; i < k; i++) { snprintf(p, sizeof(p), "/usb0/next/many/f%d.bin", i); r.fs.put(p, pat(10, i)); }
        CHECK(r.mount()); Fat f(r.d); uint32_t dir; Fat::Ent e; CHECK(f.find("many", &dir, &e));
        for (Fat::Ent &x : f.list(e.first)) f.freec(x.first);
        f.leave(dir, e); f.freec(e.first);
        f.create("x.bin", pat(100, 1)); f.mkdir("many"); f.create("many/f1.bin", pat(100, 2));
        clock_t worst = 0; int steps = 0;
        for (r.io.delay_ms(2000); fatcard_table()->dirty(r.d) && steps < 200000; steps++, r.io.t += 25) { const clock_t t = ::clock(); fatcard_table()->idle_slice(r.d); if (::clock() - t > worst) worst = ::clock() - t; }
        Tree h = r.host(); int left = 0; for (auto &x : h) left += !x.first.compare(0, 5, "many/");
        CHECK(!fatcard_table()->dirty(r.d)); CHECK_EQ(left, 1); CHECK(h["many/f1.bin"] == pat(100, 2) && h["x.bin"] == pat(100, 1)); CHECK_EQ(work_left(r), 0);
        printf("S21: a folder of %d files deleted and made again: %d slices, the longest %u ms on this computer\n", k, steps, (unsigned)(worst * 1000 / CLOCKS_PER_SEC));
    }
    drain();
}

// Folders that somebody removes, or replaces by a file, while the card is mounted.
static void s22_folder_removed_outside()
{
    for (int kind = 0; kind < 5; kind++) {
        Rig r; fill(r.fs); CHECK(r.mount()); Fat f(r.d); drain();
        if (kind == 0 || kind == 2) f.create("dot/new.bin", pat(100, 3));
        if (kind == 1) f.rewrite("dot/ls", pat(100, 3));
        if (kind == 3) f.del("dot/ls");
        if (kind == 4) { f.mkdir("dot/in"); f.create("dot/in/new.bin", pat(100, 3)); f.rename("dot/ls", "dot/in/ls"); }
        r.fs.wipe("/usb0/next/dot"); if (kind == 2) r.fs.put("/usb0/next/dot", pat(33, 3));
        f.create("other.bin", pat(50, 1));
        CHECK(r.d->sync()); CHECK(!fatcard_table()->dirty(r.d)); CHECK(r.host()["other.bin"] == pat(50, 1));
        if (kind != 3) CHECK(in_folder(r, pat(100, 3)));
        if (kind == 2) { CHECK(r.host()["dot"] == pat(33, 3)); CHECK(r.host()["dot~card1/new.bin"] == pat(100, 3)); }
        if (kind == 2) { f.rewrite("dot/new.bin", pat(120, 4)); CHECK(r.d->sync()); CHECK(r.host()["dot~card1/new.bin"] == pat(120, 4)); }
        CHECK(!noticed("does not take"));
    }
}

// A name that is taken at the last moment, between the look at the folder and the rename: the index gets the name the file has now. For a file, a folder with files in it, and a power cut after it.
static void s23_name_taken_late()
{
    for (int kind = 0; kind < 3; kind++) {
        Rig r; fill(r.fs); CHECK(r.mount()); Fat f(r.d); drain();
        if (kind) { f.mkdir("made"); f.create("made/x.bin", pat(500, 1)); f.rename("made", "neu"); CHECK(r.d->sync()); f.rename("neu", "last"); f.create("last/y.bin", pat(600, 2)); } else f.create("last", pat(500, 1));
        r.fs.trap = "/usb0/next/last"; CHECK(!r.d->sync()); CHECK(r.fs.has("/usb0/next/last"));
        if (kind == 2) { r.d = 0; CHECK(r.mount()); } else { ticks(r); CHECK(!fatcard_table()->dirty(r.d)); }
        CHECK(noticed("~card1")); Tree h = r.host(); CHECK(h["last"] == pat(77, 9));
        if (!kind) {
            CHECK(h["last~card1"] == pat(500, 1)); CHECK(f.tree()["last"] == pat(500, 1));
            f.rewrite("last", pat(510, 3)); CHECK(r.d->sync()); CHECK(r.host()["last~card1"] == pat(510, 3)); f.del("last"); CHECK(r.d->sync()); CHECK(!r.fs.has("/usb0/next/last~card1"));
        } else {
            CHECK(h["last~card1/x.bin"] == pat(500, 1) && h["last~card1/y.bin"] == pat(600, 2)); 
            if (kind == 1) { CHECK(f.tree()["last/y.bin"] == pat(600, 2)); f.poke("last/x.bin", 0, 7); f.del("last/y.bin"); CHECK(r.d->sync()); CHECK(!r.fs.has("/usb0/next/last~card1/y.bin")); CHECK_EQ(r.host()["last~card1/x.bin"][0], 7); }
        }
        CHECK(r.host()["last"] == pat(77, 9)); CHECK_EQ(work_left(r), 0); drain();
    }
}

// A file removed outside of which the machine changed a part: that part is saved beside, the rest is zeros, and the person is told. What the machine wrote whole is saved under its name.
static void s24_parts_missing()
{
    Rig r; fill(r.fs); CHECK(r.mount()); Fat f(r.d); drain();
    f.create("other.bin", pat(50, 1)); f.poke("games/big.nex", 3, 0xAB); f.rewrite("TBBLUE.FW", pat(9000, 7));
    r.fs.files.erase("/usb0/next/games/big.nex"); r.fs.files.erase("/usb0/next/tbblue.fw");
    CHECK(r.d->sync()); CHECK(!fatcard_table()->dirty(r.d)); CHECK(noticed("parts of big~card1.nex are missing"));
    Bytes want(70000); memset(&want[3 * 512], 0xAB, 512); Tree h = r.host();
    CHECK(h["games/big~card1.nex"] == want); CHECK(!h.count("games/big.nex")); CHECK(h["other.bin"] == pat(50, 1)); CHECK(h["tbblue.fw"] == pat(9000, 7));
    r.fs.put("/usb0/next/games/big.nex", pat(70000, 6));                     // put back: it is not touched any more
    f.poke("games/big.nex", 4, 0xCD); memset(&want[4 * 512], 0xCD, 512); CHECK(r.d->sync()); CHECK(r.host()["games/big~card1.nex"] == want); CHECK(r.host()["games/big.nex"] == pat(70000, 6));
    drain();
}

// The work folder: only what this code has made is cleaned. A journal that cannot be read is not called damaged. A save that is tried many times tells the name beside once, when it is done.
static void s25_work_folder_and_texts()
{
    {
        Rig r; fill(r.fs); const std::string w = WORK;
        for (const char *n : { "n3", "g4", "scratch2", "o7", "notes.txt", "n1.tap" }) r.fs.put(w + n, pat(9, 9));
        CHECK(r.mount()); CHECK(!r.fs.has(w + "n3") && !r.fs.has(w + "g4") && !r.fs.has(w + "scratch2")); CHECK(r.fs.has(w + "o7") && r.fs.has(w + "notes.txt") && r.fs.has(w + "n1.tap")); CHECK(noticed("older version"));
        Fat f(r.d); f.rewrite("TBBLUE.FW", pat(100, 1)); CHECK(r.d->sync()); CHECK(r.fs.files[w + "o7"] == pat(9, 9));
    }
    {
        Rig r; fill(r.fs, "/nas"); CHECK(r.mount("/nas/next")); Fat f(r.d); f.rename("dot/ls", "dot/ls2"); f.create("note.txt", pat(50, 1)); r.fs.put("/nas/next/note.txt", pat(60, 2)); drain();
        r.fs.deny = "/nas/next/dot"; idle(r, 3000); r.io.delay_ms(FC_RETRY_SLOW_MS + 1); idle(r, 3000); CHECK(!noticed("card1"));
        r.d = 0; r.fs.read_budget = 0; CHECK(!r.mount("/nas/next")); printf("S25: %s\n", r.msg); CHECK(strstr(r.msg, "cannot be read now") && !strstr(r.msg, "then delete"));
        r.fs.read_budget = 1; CHECK(!r.mount("/nas/next")); CHECK(strstr(r.msg, "cannot be read now") && !strstr(r.msg, "then delete"));
        r.fs.read_budget = -1; r.fs.deny = ""; CHECK(r.mount("/nas/next")); CHECK(r.host("/nas/next/")["note~card1.txt"] == pat(50, 1) && r.host("/nas/next/")["note.txt"] == pat(60, 2));
    }
    drain();
}

// Arguments: the numbers of the scenarios to run (a negative control runs the one that has to see it); none: all.
int main(int argc, char **argv)
{
    static const struct { int no; void (*fn)(); } all[] = { { 1, s1_mount_and_read }, { 2, s2_limits }, { 3, s3_share }, { 4, s4_write_back }, { 5, s5_power_cut }, { 6, s6_outside }, { 7, s7_medium_full },
        { 8, s8_damaged_card }, { 9, s9_idle_slices }, { 10, s10_read_during_apply }, { 11, s11_clusters_change_hands }, { 12, s12_size_and_memory },
        { 13, s13_new_entry_first }, { 14, s14_damaged_journal }, { 15, s15_hidden_files }, { 16, s16_server_refuses }, { 17, s17_local_hiccups }, { 18, s18_small_things }, { 19, s19_changed_while_it_waits }, { 20, s20_doubt_found_late },
        { 21, s21_full_folder }, { 22, s22_folder_removed_outside }, { 23, s23_name_taken_late }, { 24, s24_parts_missing }, { 25, s25_work_folder_and_texts } };
    for (auto &a : all) {
        bool on = argc < 2;
        for (int k = 1; k < argc; k++) on = on || atoi(argv[k]) == a.no;
        if (on) a.fn();
    }
    DONE("test_fatcard");
}
