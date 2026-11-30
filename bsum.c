/* bsum — print a brittle digest of files, like sha256sum.
 * bsum [-1|-2|-3|-4|-5] [--] [FILE...] (default -4; no FILE or "-" means stdin) */
#include <stdio.h>
#include <string.h>
#include "brittle.h"

static int hash_stream(const char *name, FILE *f, int close_file, int v) {
    uint8_t buf[1 << 16], h[32];
    bt_stream s;
    bt_stream_init(&s, v);
    for (;;) {
        size_t n = fread(buf, 1, sizeof buf, f);
        bt_stream_update(&s, buf, n);
        if (n < sizeof buf) {
            if (ferror(f)) {
                perror(name);
                if (close_file) fclose(f);
                return 1;
            }
            break;
        }
    }
    if (close_file && fclose(f)) {
        perror(name);
        return 1;
    }
    bt_stream_final(&s, h);

    int escape = strpbrk(name, "\\\n\r") != NULL;
    if (escape) putchar('\\');
    for (size_t j = 0; j < bt_digest_len(v); j++) printf("%02x", h[j]);
    printf("  ");
    for (const char *p = name; *p; p++) {
        if (*p == '\\') printf("\\\\");
        else if (*p == '\n') printf("\\n");
        else if (*p == '\r') printf("\\r");
        else putchar((unsigned char)*p);
    }
    putchar('\n');
    return 0;
}

int main(int argc, char **argv) {
    int v = 4, i = 1, rc = 0;
    if (i < argc && argv[i][0] == '-' && argv[i][1] >= '1' && argv[i][1] <= '5' && !argv[i][2]) v = argv[i++][1] - '0';
    if (i < argc && !strcmp(argv[i], "--")) i++;
    if (i == argc) {
        rc = hash_stream("-", stdin, 0, v);
    } else {
        for (; i < argc; i++) {
            FILE *f = stdin;
            int close_file = !strcmp(argv[i], "-") ? 0 : 1;
            if (close_file) {
                f = fopen(argv[i], "rb");
                if (!f) { perror(argv[i]); rc = 1; continue; }
            }
            rc |= hash_stream(argv[i], f, close_file, v);
        }
    }
    if (fflush(stdout) == EOF || ferror(stdout)) {
        perror("stdout");
        rc = 1;
    }
    return rc;
}
