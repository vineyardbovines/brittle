/* File handling for the attacks that rewrite their inputs (gauss2, wagner3). */
#ifndef BRITTLE_ATTACK_IO_H
#define BRITTLE_ATTACK_IO_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../brittle.h"

typedef struct {
    const char *path;
    uint8_t *data;
    size_t len;
    struct stat st;
} attack_file;

static void *attack_xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) { fprintf(stderr, "out of memory\n"); exit(1); }
    return p;
}

/* read a whole file, or exit with an error */
static void attack_read(attack_file *f, const char *path) {
    memset(f, 0, sizeof *f);
    f->path = path;
    FILE *in = fopen(path, "rb");
    if (!in || fstat(fileno(in), &f->st)) { perror(path); exit(1); }
    size_t cap = 1 << 16;
    f->data = attack_xmalloc(cap);
    for (size_t r; (r = fread(f->data + f->len, 1, cap - f->len, in)) > 0;)
        if ((f->len += r) == cap) {
            if (!(f->data = realloc(f->data, cap *= 2))) { fprintf(stderr, "out of memory\n"); exit(1); }
        }
    if (ferror(in) || fclose(in)) { perror(path); exit(1); }
}

static int attack_same_file(const attack_file *a, const attack_file *b) {
    return a->st.st_dev == b->st.st_dev && a->st.st_ino == b->st.st_ino;
}

/* write data to a temporary next to f, with f's permissions; returns its name */
static char *attack_stage(const attack_file *f, const uint8_t *data, size_t n) {
    size_t len = strlen(f->path);
    char *tmp = attack_xmalloc(len + 12);
    memcpy(tmp, f->path, len);
    memcpy(tmp + len, ".tmp.XXXXXX", 12);
    int fd = mkstemp(tmp);
    FILE *out = fd < 0 ? NULL : fdopen(fd, "wb");
    int ok = out && !fchmod(fd, f->st.st_mode & 07777) && fwrite(data, 1, n, out) == n;
    if (out ? fclose(out) : (fd >= 0 && close(fd))) ok = 0;
    if (ok) return tmp;
    perror(f->path);
    if (fd >= 0) unlink(tmp);
    free(tmp);
    return NULL;
}

/* replace both files. Both are fully written before either is renamed into
   place, so a write failure (full disk, unwritable directory) leaves the
   originals as they were. */
static int attack_write_pair(const attack_file *a, const uint8_t *ad, size_t an,
                             const attack_file *b, const uint8_t *bd, size_t bn) {
    char *ta = attack_stage(a, ad, an);
    char *tb = ta ? attack_stage(b, bd, bn) : NULL;
    if (ta && tb) {
        if (rename(ta, a->path)) {
            perror(a->path);
        } else {
            free(ta);
            ta = NULL;
            if (!rename(tb, b->path)) { free(tb); return 0; }
            perror(b->path);
            fprintf(stderr, "%s was already rewritten\n", a->path);
        }
    }
    if (ta) unlink(ta), free(ta);
    if (tb) unlink(tb), free(tb);
    return 1;
}

#endif
