/* extend1 — length-extension forgery against brittle1 used as a MAC.
 *
 * A server signs requests as tag = brittle1(secret || request). The attacker
 * sees one signed request and its tag, never the secret or its length, and asks
 * the server to verify guesses. brittle1's digest is its whole chaining state,
 * so the attacker resumes hashing from the tag and appends whatever they like.
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "../brittle.h"

/* ---- server: the only code that sees the secret */
static uint8_t secret[64];
static size_t secret_len;

static void server_init(void) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, secret, sizeof secret) != (ssize_t)sizeof secret) exit(1);
    close(fd);
    secret_len = 8 + secret[0] % 33; /* 8..40 bytes, unknown to the attacker */
}
static void server_sign(const uint8_t *m, size_t n, uint8_t tag[16]) {
    uint8_t *buf = malloc(secret_len + n);
    if (!buf) { perror("malloc"); exit(1); }
    memcpy(buf, secret, secret_len);
    memcpy(buf + secret_len, m, n);
    brittle1(buf, secret_len + n, tag);
    free(buf);
}
static int server_verify(const uint8_t *m, size_t n, const uint8_t tag[16]) {
    uint8_t want[16];
    server_sign(m, n, want);
    return !memcmp(want, tag, 16);
}

static void show(const char *label, const uint8_t *m, size_t n) {
    printf("%-9s", label);
    for (size_t i = 0; i < n; i++)
        if (m[i] >= 0x20 && m[i] < 0x7f) putchar(m[i]);
        else printf("\\x%02x", m[i]);
    printf("\n");
}
static void showtag(const char *label, const uint8_t t[16]) {
    printf("%-9s", label);
    for (int i = 0; i < 16; i++) printf("%02x", t[i]);
    printf("\n");
}

int main(void) {
    server_init();
    const char *req = "to=bob&amount=10";
    uint8_t tag[16];
    server_sign((const uint8_t *)req, strlen(req), tag);
    show("signed:", (const uint8_t *)req, strlen(req));
    showtag("tag:", tag);

    /* ---- attacker: has req and tag, nothing else */
    const char *evil = "&to=mallory&amount=1000000";
    size_t rn = strlen(req), en = strlen(evil);
    uint8_t forged[256], ftag[16];
    for (size_t guess = 0; guess <= 64; guess++) {
        uint8_t glue[24];
        size_t gn = brittle1_padding(guess + rn, glue); /* what brittle1 appended after req */
        memcpy(forged, req, rn);
        memcpy(forged + rn, glue, gn);
        memcpy(forged + rn + gn, evil, en);
        /* the tag IS the chaining value after guess+rn+gn bytes: keep going */
        brittle1_resume(tag, guess + rn + gn, evil, en, ftag);
        if (server_verify(forged, rn + gn + en, ftag)) {
            show("forged:", forged, rn + gn + en);
            showtag("tag:", ftag);
            printf("server accepts it (secret length %zu, found in %zu guesses);\n"
                   "a query parser that keeps the last value pays mallory 1000000.\n", guess, guess + 1);
            return 0;
        }
    }
    printf("FAIL: no forgery accepted\n");
    return 1;
}
