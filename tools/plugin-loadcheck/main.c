// plugin-loadcheck verifies, inside the image that will run the
// framework host, that the packaged business library set can
// actually be loaded and that everything it pulls in is covered by
// the host manifest's trusted files.
//
// It performs two checks:
//
//  1. Load simulation. It repeats the framework host's load
//     sequence (see internal/host/plugin.go): each packaged
//     dependency library named on the command line is dlopen'ed by
//     full path from the business library's directory with
//     RTLD_NOW | RTLD_GLOBAL, then the business library itself is
//     dlopen'ed the same way, then the entry point
//     RatlsPluginStart is looked up with dlsym. The entry point is
//     never called. Any failure prints the dynamic loader's own
//     error text (the missing library, the undefined symbol, the
//     architecture mismatch) and exits non-zero.
//
//  2. Trusted closure audit (with --manifest). The full transitive
//     DT_NEEDED closure of the business library and its packaged
//     dependencies is computed by walking the ELF files, resolving
//     each needed name the way the loader does in this image:
//     the packaged directory first (a file there whose SONAME or
//     name matches, mirroring the host's preload), then the
//     requirer's DT_RUNPATH / DT_RPATH, then the image's library
//     directories in ld.so.conf order followed by the compiled-in
//     defaults. Every file in the closure must appear in the
//     sgx.trusted_files set of the rendered manifest given with
//     --manifest; a closure member that resolves outside the
//     trusted set, or cannot be resolved at all, fails the check
//     and is reported together with the file whose dependency
//     pulled it in. As a cross-check, the set of libraries the
//     loader actually loaded during the load simulation (from
//     dl_iterate_phdr, before/after) is audited against the same
//     trusted set.
//
// With --audit-only, nothing is loaded: the named files (used for
// the framework binaries rqlited and ratls-host) get only the
// closure audit of check 2, each against its own service's
// manifest.
//
// With --require-trusted PATH, the named file must additionally
// be present in the image and appear in the manifest's trusted
// files. The packaging uses it for the node's CA root bundle:
// the one trusted file no ELF closure reaches (the node's TLS
// verification opens it at runtime, through the system root
// pool), so without this check its absence from the trusted set
// would pass every other check in this tool.
//
// Usage:
//   plugin-loadcheck [--manifest PATH] [--require-trusted PATH] PLUGIN [DEP ...]
//   plugin-loadcheck --manifest PATH [--require-trusted PATH] --audit-only FILE ...
//
// DEP entries are dependency library file names, resolved against
// the directory containing PLUGIN, exactly as the host resolves
// RATLS_HOST_PLUGIN_DEPS.

#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

// ---------------------------------------------------------------------------
// Small utilities: growable string lists and string sets.
// ---------------------------------------------------------------------------

typedef struct {
    char **items;
    size_t len, cap;
} strlist;

static void die_oom(void) {
    fprintf(stderr, "plugin-loadcheck: out of memory\n");
    exit(2);
}

static void sl_push(strlist *l, const char *s) {
    if (l->len == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 16;
        l->items = realloc(l->items, l->cap * sizeof(char *));
        if (!l->items) die_oom();
    }
    l->items[l->len] = strdup(s);
    if (!l->items[l->len]) die_oom();
    l->len++;
}

static int sl_contains(const strlist *l, const char *s) {
    for (size_t i = 0; i < l->len; i++)
        if (strcmp(l->items[i], s) == 0) return 1;
    return 0;
}

static char *xstrdup(const char *s) {
    char *p = strdup(s);
    if (!p) die_oom();
    return p;
}

static char *path_join(const char *dir, const char *name) {
    char buf[PATH_MAX];
    snprintf(buf, sizeof buf, "%s/%s", dir, name);
    return xstrdup(buf);
}

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static char *dir_name(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) return xstrdup(".");
    if (slash == path) return xstrdup("/");
    size_t n = (size_t)(slash - path);
    char *d = malloc(n + 1);
    if (!d) die_oom();
    memcpy(d, path, n);
    d[n] = '\0';
    return d;
}

// Canonical path of path (symlinks resolved), or a copy of path
// itself when it cannot be canonicalised.
static char *canon_path(const char *path) {
    char buf[PATH_MAX];
    if (realpath(path, buf) != NULL) return xstrdup(buf);
    return xstrdup(path);
}

static int file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

// ---------------------------------------------------------------------------
// ELF parsing: DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH of one file.
// ---------------------------------------------------------------------------

typedef struct {
    char *soname;      // NULL when the file has no DT_SONAME
    strlist needed;    // DT_NEEDED names, in order
    char *rpath;       // NULL when absent
    char *runpath;     // NULL when absent
    int is_elf;        // 0 when the file is not a 64-bit ELF object
} elf_info;

static void elf_info_free(elf_info *e) {
    free(e->soname);
    free(e->rpath);
    free(e->runpath);
    for (size_t i = 0; i < e->needed.len; i++) free(e->needed.items[i]);
    free(e->needed.items);
    memset(e, 0, sizeof *e);
}

// Translate a virtual address to a file offset through PT_LOAD.
static long vaddr_to_offset(const Elf64_Phdr *loads, size_t nloads, Elf64_Addr addr) {
    for (size_t i = 0; i < nloads; i++) {
        const Elf64_Phdr *p = &loads[i];
        if (p->p_type != PT_LOAD) continue;
        if (addr >= p->p_vaddr && addr < p->p_vaddr + p->p_filesz)
            return (long)(p->p_offset + (addr - p->p_vaddr));
    }
    return -1;
}

static int parse_elf(const char *path, elf_info *out) {
    memset(out, 0, sizeof *out);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    unsigned char *buf = malloc((size_t)size ? (size_t)size : 1);
    if (!buf) die_oom();
    if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size) {
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);

    int rc = -1;
    if (size < (long)sizeof(Elf64_Ehdr)) goto done;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)buf;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_ident[EI_DATA] != ELFDATA2LSB)
        goto done;  // not a 64-bit little-endian ELF: is_elf stays 0
    out->is_elf = 1;

    if (eh->e_phoff == 0 || eh->e_phentsize < sizeof(Elf64_Phdr)) goto done;
    size_t nph = eh->e_phnum;
    if ((long)(eh->e_phoff + nph * sizeof(Elf64_Phdr)) > size) goto done;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(buf + eh->e_phoff);

    const Elf64_Dyn *dyn = NULL;
    size_t ndyn = 0;
    for (size_t i = 0; i < nph; i++) {
        if (ph[i].p_type == PT_DYNAMIC) {
            dyn = (const Elf64_Dyn *)(buf + ph[i].p_offset);
            ndyn = ph[i].p_filesz / sizeof(Elf64_Dyn);
            break;
        }
    }
    if (!dyn) { rc = 0; goto done; }

    Elf64_Addr strtab_addr = 0;
    long soname_off = -1, rpath_off = -1, runpath_off = -1;
    strlist needed_offs = {0};
    for (size_t i = 0; i < ndyn; i++) {
        switch (dyn[i].d_tag) {
        case DT_NEEDED: {
            char tmp[32];
            snprintf(tmp, sizeof tmp, "%lld", (long long)dyn[i].d_un.d_val);
            sl_push(&needed_offs, tmp);
            break;
        }
        case DT_SONAME: soname_off = (long)dyn[i].d_un.d_val; break;
        case DT_RPATH: rpath_off = (long)dyn[i].d_un.d_val; break;
        case DT_RUNPATH: runpath_off = (long)dyn[i].d_un.d_val; break;
        case DT_STRTAB: strtab_addr = dyn[i].d_un.d_ptr; break;
        default: break;
        }
    }
    if (strtab_addr == 0) {
        for (size_t i = 0; i < needed_offs.len; i++) free(needed_offs.items[i]);
        free(needed_offs.items);
        rc = 0;
        goto done;
    }
    long strtab_off = vaddr_to_offset(ph, nph, strtab_addr);
    if (strtab_off < 0) {
        for (size_t i = 0; i < needed_offs.len; i++) free(needed_offs.items[i]);
        free(needed_offs.items);
        goto done;
    }
    // String at strtab offset o, bounds-checked against the file.
    #define ELF_STR(o) \
        ((strtab_off + (o) >= 0 && strtab_off + (o) < size) \
             ? (const char *)(buf + strtab_off + (o)) : "")
    for (size_t i = 0; i < needed_offs.len; i++) {
        long o = strtol(needed_offs.items[i], NULL, 10);
        sl_push(&out->needed, ELF_STR(o));
        free(needed_offs.items[i]);
    }
    free(needed_offs.items);
    if (soname_off >= 0) out->soname = xstrdup(ELF_STR(soname_off));
    if (rpath_off >= 0) out->rpath = xstrdup(ELF_STR(rpath_off));
    if (runpath_off >= 0) out->runpath = xstrdup(ELF_STR(runpath_off));
    #undef ELF_STR
    rc = 0;
done:
    free(buf);
    return rc;
}

// ---------------------------------------------------------------------------
// Dependency graph: nodes are files, edges are DT_NEEDED entries.
// ---------------------------------------------------------------------------

typedef struct {
    char *path;         // resolved path as constructed
    char *canon;        // canonicalised path (node identity)
    char *soname;       // DT_SONAME or NULL
    char *via;          // needed name that pulled this node in (NULL for roots)
    char *requirer;     // path of the file whose DT_NEEDED pulled it in
    elf_info elf;
    int walked;
} node;

static node *g_nodes = NULL;
static size_t g_nnodes = 0, g_nodes_cap = 0;

static node *node_by_canon(const char *canon) {
    for (size_t i = 0; i < g_nnodes; i++)
        if (strcmp(g_nodes[i].canon, canon) == 0) return &g_nodes[i];
    return NULL;
}

static node *node_add(const char *path, const char *via, const char *requirer) {
    char *canon = canon_path(path);
    node *existing = node_by_canon(canon);
    if (existing) {
        free(canon);
        return existing;
    }
    if (g_nnodes == g_nodes_cap) {
        g_nodes_cap = g_nodes_cap ? g_nodes_cap * 2 : 32;
        g_nodes = realloc(g_nodes, g_nodes_cap * sizeof(node));
        if (!g_nodes) die_oom();
    }
    node *n = &g_nodes[g_nnodes++];
    memset(n, 0, sizeof *n);
    n->path = xstrdup(path);
    n->canon = canon;
    n->via = via ? xstrdup(via) : NULL;
    n->requirer = requirer ? xstrdup(requirer) : NULL;
    if (parse_elf(path, &n->elf) == 0 && n->elf.is_elf)
        n->soname = n->elf.soname ? xstrdup(n->elf.soname) : NULL;
    return n;
}

// Unresolvable DT_NEEDED records: (needed name, requirer path).
static strlist g_unres_names;    // parallel lists
static strlist g_unres_requirers;

// The packaged directory listing, parsed once: for the
// packaged-directory-first resolution step.
typedef struct {
    char *path;
    char *soname;  // NULL when none or not ELF
} pkg_entry;
static pkg_entry *g_pkg = NULL;
static size_t g_npkg = 0;

static void pkg_scan(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char *full = path_join(dir, de->d_name);
        if (!file_exists(full)) { free(full); continue; }
        elf_info ei;
        pkg_entry e;
        e.path = full;
        e.soname = NULL;
        if (parse_elf(full, &ei) == 0 && ei.is_elf && ei.soname)
            e.soname = xstrdup(ei.soname);
        elf_info_free(&ei);
        g_pkg = realloc(g_pkg, (g_npkg + 1) * sizeof(pkg_entry));
        if (!g_pkg) die_oom();
        g_pkg[g_npkg++] = e;
    }
    closedir(d);
}

// Expand $ORIGIN in a search path element to the requirer's dir.
static char *expand_origin(const char *elem, const char *origin_dir) {
    const char *hit = strstr(elem, "$ORIGIN");
    if (!hit) hit = strstr(elem, "${ORIGIN}");
    if (!hit) return xstrdup(elem);
    size_t tok = (hit[1] == '{') ? 8 : 7;  // "${ORIGIN}" or "$ORIGIN"
    size_t pre = (size_t)(hit - elem);
    const char *post = hit + tok;
    char buf[PATH_MAX];
    snprintf(buf, sizeof buf, "%.*s%s%s", (int)pre, elem, origin_dir, post);
    return xstrdup(buf);
}

// Search a colon-separated path list for a file named name.
static char *search_path_list(const char *list, const char *name, const char *origin_dir) {
    if (!list) return NULL;
    char *copy = xstrdup(list);
    char *save = NULL;
    for (char *tok = strtok_r(copy, ":", &save); tok; tok = strtok_r(NULL, ":", &save)) {
        if (tok[0] == '\0') continue;
        char *dir = expand_origin(tok, origin_dir);
        char *cand = path_join(dir, name);
        free(dir);
        if (file_exists(cand)) {
            free(copy);
            return cand;
        }
        free(cand);
    }
    free(copy);
    return NULL;
}

// The image's library directories, in the order the loader
// this audit answers for consults them. That loader is the
// enclave's: the Gramine runtime's dynamic linker resolves a
// DT_NEEDED name in its own runtime directory (its one
// compiled-in default directory), so that directory comes
// first; the remaining entries keep this image's /etc/ld.so.conf
// order for any name the runtime does not carry.
static const char *const g_sysdirs[] = {
    "/usr/lib/x86_64-linux-gnu/gramine/runtime/glibc",
    "/usr/local/lib",
    "/usr/local/lib/x86_64-linux-gnu",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib",
    "/usr/lib",
    "/lib64",
    NULL,
};

// Resolve one DT_NEEDED name to a file, following the loader's
// priority in this image: packaged directory first, then the
// requirer's runpath/rpath, then the system directories.
static char *resolve_needed(const char *name, const node *requirer) {
    if (strchr(name, '/')) {
        if (file_exists(name)) return xstrdup(name);
        return NULL;
    }
    // Packaged directory first: a file whose SONAME or file name
    // matches, mirroring the host's preload of the packaged set.
    for (size_t i = 0; i < g_npkg; i++) {
        if ((g_pkg[i].soname && strcmp(g_pkg[i].soname, name) == 0) ||
            strcmp(base_name(g_pkg[i].path), name) == 0)
            return xstrdup(g_pkg[i].path);
    }
    // The requirer's own search paths.
    if (requirer) {
        char *rdir = dir_name(requirer->path);
        char *hit = NULL;
        if (requirer->elf.runpath)
            hit = search_path_list(requirer->elf.runpath, name, rdir);
        else if (requirer->elf.rpath)
            hit = search_path_list(requirer->elf.rpath, name, rdir);
        free(rdir);
        if (hit) return hit;
    }
    // System directories.
    for (size_t i = 0; g_sysdirs[i]; i++) {
        char *cand = path_join(g_sysdirs[i], name);
        if (file_exists(cand)) return cand;
        free(cand);
    }
    return NULL;
}

// Walk the closure from the roots (the business library and the
// packaged dependencies), recording provenance and unresolvable
// names.
static void walk_closure(void) {
    int progress = 1;
    while (progress) {
        progress = 0;
        for (size_t i = 0; i < g_nnodes; i++) {
            node *n = &g_nodes[i];
            if (n->walked) continue;
            n->walked = 1;
            progress = 1;
            for (size_t j = 0; j < n->elf.needed.len; j++) {
                const char *name = n->elf.needed.items[j];
                char *resolved = resolve_needed(name, n);
                if (!resolved) {
                    sl_push(&g_unres_names, name);
                    sl_push(&g_unres_requirers, n->path);
                    continue;
                }
                node_add(resolved, name, n->path);
                free(resolved);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Trusted set from a rendered Gramine manifest.
// ---------------------------------------------------------------------------

static strlist g_trusted_files;  // canonical paths of trusted files
static strlist g_trusted_dirs;   // canonical paths of trusted directory entries

static void trusted_load(const char *manifest_path) {
    FILE *f = fopen(manifest_path, "r");
    if (!f) {
        fprintf(stderr, "plugin-loadcheck: cannot read manifest %s\n", manifest_path);
        exit(1);
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int in_trusted = 0;
    while ((len = getline(&line, &cap, f)) >= 0) {
        // Trim leading whitespace for section detection.
        const char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (s[0] == '[') {
            in_trusted = (strncmp(s, "[[sgx.trusted_files]]", 21) == 0);
            continue;
        }
        if (!in_trusted) continue;
        const char *uri = strstr(s, "uri");
        if (!uri) continue;
        const char *q1 = strchr(uri, '"');
        if (!q1) continue;
        const char *q2 = strchr(q1 + 1, '"');
        if (!q2) continue;
        char val[PATH_MAX];
        size_t n = (size_t)(q2 - (q1 + 1));
        if (n >= sizeof val) continue;
        memcpy(val, q1 + 1, n);
        val[n] = '\0';
        if (strncmp(val, "file:", 5) != 0) continue;
        const char *p = val + 5;
        char *canon = canon_path(p);
        size_t plen = strlen(p);
        if (plen > 0 && p[plen - 1] == '/') {
            if (!sl_contains(&g_trusted_dirs, canon)) sl_push(&g_trusted_dirs, canon);
        } else {
            if (!sl_contains(&g_trusted_files, canon)) sl_push(&g_trusted_files, canon);
        }
        free(canon);
    }
    free(line);
    fclose(f);
}

static int is_trusted(const char *canon) {
    if (sl_contains(&g_trusted_files, canon)) return 1;
    for (size_t i = 0; i < g_trusted_dirs.len; i++) {
        const char *d = g_trusted_dirs.items[i];
        size_t dl = strlen(d);
        if (strncmp(canon, d, dl) == 0 && canon[dl] == '/') return 1;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Loaded-object enumeration for the cross-check.
// ---------------------------------------------------------------------------

typedef struct {
    strlist *out;
} phdr_ctx;

static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    phdr_ctx *ctx = data;
    if (info->dlpi_name && info->dlpi_name[0] != '\0') {
        char *canon = canon_path(info->dlpi_name);
        if (!sl_contains(ctx->out, canon)) sl_push(ctx->out, canon);
        free(canon);
    }
    return 0;
}

static void collect_loaded(strlist *out) {
    phdr_ctx ctx = {out};
    dl_iterate_phdr(phdr_cb, &ctx);
}

// Audit the computed closure against the trusted set: every
// closure file must be trusted, and every DT_NEEDED name must
// have resolved. Returns the number of failures.
static int audit_graph(const char *manifest) {
    int failures = 0;
    for (size_t i = 0; i < g_nnodes; i++) {
        node *n = &g_nodes[i];
        if (is_trusted(n->canon)) continue;
        if (n->requirer)
            fprintf(stderr,
                    "plugin-loadcheck: %s (%s) required by %s is not in the trusted files of %s\n",
                    n->via ? n->via : base_name(n->path), n->canon, n->requirer, manifest);
        else
            fprintf(stderr,
                    "plugin-loadcheck: %s is not in the trusted files of %s\n",
                    n->canon, manifest);
        failures++;
    }
    for (size_t i = 0; i < g_unres_names.len; i++) {
        fprintf(stderr,
                "plugin-loadcheck: %s required by %s cannot be resolved to any file in this image\n",
                g_unres_names.items[i], g_unres_requirers.items[i]);
        failures++;
    }
    return failures;
}

// ---------------------------------------------------------------------------
// Main.
// ---------------------------------------------------------------------------

int main(int argc, char **argv) {
    const char *manifest = NULL;
    const char *require_trusted = NULL;
    int audit_only = 0;
    int argi = 1;
    while (argi < argc && argv[argi][0] == '-' && argv[argi][1] == '-') {
        if (strcmp(argv[argi], "--manifest") == 0 && argi + 1 < argc) {
            manifest = argv[argi + 1];
            argi += 2;
        } else if (strcmp(argv[argi], "--require-trusted") == 0 && argi + 1 < argc) {
            require_trusted = argv[argi + 1];
            argi += 2;
        } else if (strcmp(argv[argi], "--audit-only") == 0) {
            audit_only = 1;
            argi++;
        } else {
            break;
        }
    }
    if (argi >= argc || (audit_only && !manifest) ||
        (require_trusted && !manifest)) {
        fprintf(stderr,
                "usage: plugin-loadcheck [--manifest PATH] [--require-trusted PATH] PLUGIN [DEP ...]\n"
                "       plugin-loadcheck --manifest PATH [--require-trusted PATH] --audit-only FILE ...\n");
        return 2;
    }
    const char *plugin = argv[argi];
    char *pkgdir = dir_name(plugin);
    int ndeps = argc - argi - 1;
    char **deps = argv + argi + 1;

    int failures = 0;

    // The audit graph is built before loading so that its
    // unresolvable records are available to explain a load failure.
    if (manifest) {
        trusted_load(manifest);
        if (require_trusted) {
            if (!file_exists(require_trusted)) {
                fprintf(stderr,
                        "plugin-loadcheck: required trusted file %s does not exist in this image\n",
                        require_trusted);
                return 1;
            }
            char *canon = canon_path(require_trusted);
            if (!is_trusted(canon)) {
                fprintf(stderr,
                        "plugin-loadcheck: %s is not in the trusted files of %s (required by --require-trusted)\n",
                        require_trusted, manifest);
                free(canon);
                return 1;
            }
            printf("plugin-loadcheck: %s is in the trusted files of %s\n",
                   require_trusted, manifest);
            free(canon);
        }
        pkg_scan(pkgdir);
        if (audit_only) {
            for (int i = argi; i < argc; i++)
                node_add(argv[i], NULL, NULL);
        } else {
            node_add(plugin, NULL, NULL);
            for (int i = 0; i < ndeps; i++) {
                char *full = path_join(pkgdir, deps[i]);
                node_add(full, NULL, NULL);
                free(full);
            }
        }
        walk_closure();
    }

    if (audit_only) {
        if (audit_graph(manifest)) return 1;
        printf("plugin-loadcheck: dependency closure of %s: %zu libraries, all resolved and in the trusted files of %s\n",
               plugin, g_nnodes, manifest);
        return 0;
    }

    // ---- Load simulation: the host's exact sequence. ----
    strlist loaded_before = {0};
    collect_loaded(&loaded_before);

    for (int i = 0; i < ndeps; i++) {
        char *full = path_join(pkgdir, deps[i]);
        dlerror();  // clear
        void *h = dlopen(full, RTLD_NOW | RTLD_GLOBAL);
        if (!h) {
            const char *err = dlerror();
            fprintf(stderr, "plugin-loadcheck: loading dependency %s of business library %s: %s\n",
                    full, plugin, err ? err : "unknown error");
            failures++;
            free(full);
            break;
        }
        free(full);
    }

    void *handle = NULL;
    if (!failures) {
        dlerror();  // clear
        handle = dlopen(plugin, RTLD_NOW | RTLD_GLOBAL);
        if (!handle) {
            const char *err = dlerror();
            fprintf(stderr, "plugin-loadcheck: loading %s: %s\n",
                    plugin, err ? err : "unknown error");
            failures++;
        }
    }
    if (!failures) {
        dlerror();  // clear
        void *fn = dlsym(handle, "RatlsPluginStart");
        const char *err = dlerror();
        if (!fn || err) {
            fprintf(stderr, "plugin-loadcheck: %s does not export RatlsPluginStart: %s\n",
                    plugin, err ? err : "symbol not found");
            failures++;
        }
    }
    if (failures) {
        // Report the audit's unresolvable records alongside the
        // loader failure: they name the requirer the loader's
        // message alone does not give.
        for (size_t i = 0; i < g_unres_names.len; i++)
            fprintf(stderr,
                    "plugin-loadcheck: %s required by %s cannot be resolved to any file in this image\n",
                    g_unres_names.items[i], g_unres_requirers.items[i]);
        return 1;
    }
    printf("plugin-loadcheck: %s loads and exports RatlsPluginStart\n", plugin);

    if (!manifest) return 0;

    // ---- Trusted closure audit. ----
    // Unresolvable names fail the audit even when the loader
    // somehow satisfied them: the audit's own resolution must be
    // complete.
    failures += audit_graph(manifest);
    // Cross-check: everything the loader actually loaded for this
    // set must be trusted too.
    strlist loaded_after = {0};
    collect_loaded(&loaded_after);
    for (size_t i = 0; i < loaded_after.len; i++) {
        const char *canon = loaded_after.items[i];
        if (sl_contains(&loaded_before, canon)) continue;
        if (node_by_canon(canon)) continue;  // already audited above
        if (is_trusted(canon)) continue;
        // Find a requirer for the report.
        const char *req = NULL;
        const char *via = NULL;
        for (size_t j = 0; j < g_nnodes && !req; j++) {
            node *n = &g_nodes[j];
            for (size_t k = 0; k < n->elf.needed.len; k++) {
                char *r = resolve_needed(n->elf.needed.items[k], n);
                if (r) {
                    char *rc = canon_path(r);
                    int match = strcmp(rc, canon) == 0;
                    free(rc);
                    free(r);
                    if (match) {
                        req = n->path;
                        via = n->elf.needed.items[k];
                        break;
                    }
                }
            }
        }
        if (req)
            fprintf(stderr,
                    "plugin-loadcheck: %s (%s) required by %s is not in the trusted files of %s\n",
                    via, canon, req, manifest);
        else
            fprintf(stderr,
                    "plugin-loadcheck: %s loaded while loading %s is not in the trusted files of %s\n",
                    canon, plugin, manifest);
        failures++;
    }
    if (failures) return 1;
    printf("plugin-loadcheck: dependency closure of %s: %zu libraries, all resolved and in the trusted files of %s\n",
           plugin, g_nnodes, manifest);
    return 0;
}
