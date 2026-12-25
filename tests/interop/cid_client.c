/* A CoAP client over DTLS 1.2 with connection IDs, made with Mbed TLS. It tests if the gateway
 * keeps a session when the address of the device changes.
 *
 * cc cid_client.c -lmbedtls -lmbedx509 -lmbedcrypto
 * cid_client PORT IDENTITY KEY_HEX OWN_CID_HEX SUITE COMMAND...
 *
 * Commands: get PATH | move | upload | sleep MS | replay | replay-moved | damaged
 */
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ssl.h"
#include "mbedtls/ssl_ciphersuites.h"
#include "mbedtls/timing.h"

static struct sockaddr_in server;
static int sock = -1;
static unsigned char last[2000];
static size_t last_len;

static void die(const char *what, int code) {
    printf("error %s -0x%x\n", what, (unsigned) -code);
    exit(1);
}

static void new_address(void) {
    /* The old socket stays open, so the new one has a different port. */
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0 || connect(sock, (struct sockaddr *) &server, sizeof server) != 0) {
        die("socket", -1);
    }
}

static int out(void *ctx, const unsigned char *buf, size_t len) {
    (void) ctx;
    if (len <= sizeof last) {
        memcpy(last, buf, len);
        last_len = len;
    }
    return (int) send(sock, buf, len, 0);
}

static int in(void *ctx, unsigned char *buf, size_t len, uint32_t timeout) {
    struct pollfd p = { sock, POLLIN, 0 };
    (void) ctx;
    if (poll(&p, 1, timeout ? (int) timeout : 3000) <= 0) {
        return MBEDTLS_ERR_SSL_TIMEOUT;
    }
    return (int) recv(sock, buf, len, 0);
}

static size_t unhex(const char *text, unsigned char *bytes, size_t max) {
    size_t n = strlen(text) / 2;
    if (n > max) die("hex", -1);
    for (size_t i = 0; i < n; i++) {
        unsigned value;
        if (sscanf(text + 2 * i, "%2x", &value) != 1) die("hex", -1);
        bytes[i] = (unsigned char) value;
    }
    return n;
}

/* The last request of get(), for "again". */
static unsigned char request[200];
static size_t request_len;

/* The same CoAP message in a new record: what a device does if it did not get the answer. */
static void again(mbedtls_ssl_context *ssl) {
    unsigned char a[2000];
    int r = mbedtls_ssl_write(ssl, request, request_len);
    if (r < 0) die("write", r);
    do {
        r = mbedtls_ssl_read(ssl, a, sizeof a);
    } while (r == MBEDTLS_ERR_SSL_WANT_READ);
    if (r < 5) printf("again timeout\n");
    else printf("again %d.%02d message=%d\n", a[1] >> 5, a[1] & 31, a[3]);
}

/* Sends GET and prints the code, if the request had a connection ID, the size of the answer and
 * the payload. The next request returns the Echo value of this answer, if it has one. */
static void get(mbedtls_ssl_context *ssl, const char *path) {
    static unsigned char id, echo[40];
    static size_t echo_len;
    size_t path_len = strlen(path);
    unsigned char m[200] = { 0x41, 0x01, 0, ++id, 7 }, a[2000];
    size_t n = 5;
    if (path_len > 12) die("path", -1);
    m[n++] = (unsigned char) (0xb0 | path_len);
    memcpy(m + n, path, path_len);
    n += path_len;
    if (echo_len) { /* Echo is 252: 252 - 11 = 13 + 228 */
        m[n++] = (unsigned char) (0xd0 | (echo_len < 13 ? echo_len : 13));
        m[n++] = 228;
        if (echo_len >= 13) m[n++] = (unsigned char) (echo_len - 13);
        memcpy(m + n, echo, echo_len);
        n += echo_len;
    }
    memcpy(request, m, n);
    request_len = n;
    int r = mbedtls_ssl_write(ssl, m, n);
    if (r < 0) die("write", r);
    int with_cid = last[0] == 25;
    do {
        r = mbedtls_ssl_read(ssl, a, sizeof a);
    } while (r == MBEDTLS_ERR_SSL_WANT_READ || (r == 4 && a[1] == 0));
    if (r == MBEDTLS_ERR_SSL_TIMEOUT) {
        printf("timeout\n");
        return;
    }
    if (r < 5) die("read", r);
    size_t at = 4 + (a[0] & 15), number = 0;
    echo_len = 0;
    while (at < (size_t) r && a[at] != 0xff) {
        size_t delta = a[at] >> 4, len = a[at] & 15;
        at++;
        if (delta == 13) delta = 13 + a[at++];
        else if (delta == 14) { delta = 269 + a[at] * 256 + a[at + 1]; at += 2; }
        if (len == 13) len = 13 + a[at++];
        number += delta;
        if (at + len > (size_t) r) die("option", -1);
        if (number == 252 && len <= sizeof echo) {
            memcpy(echo, a + at, len);
            echo_len = len;
        }
        at += len;
    }
    int payload = at < (size_t) r ? r - (int) at - 1 : 0;
    printf("%d.%02d cid=%d %s ", a[1] >> 5, a[1] & 31, with_cid, r > 136 ? "large" : "small");
    printf("%.*s\n", payload < 60 ? payload : 60, a + at + 1);
}

/* Sends 640 bytes to /echo in ten blocks, each one from a new address. Then gets the last block of
 * the answer, which is right only if all blocks arrived. */
static void upload(mbedtls_ssl_context *ssl) {
    unsigned char a[2000];
    int r = 0;
    for (unsigned char num = 0; num < 11; num++) {
        /* POST, Uri-Path "echo", Block1 (27 = 11 + 13 + 3): number, more, 64 bytes. */
        unsigned char m[80] = { 0x41, 0x02, 1, num, 9, 0xb4, 'e', 'c', 'h', 'o', 0xd1, 3 };
        m[12] = (unsigned char) (num << 4 | (num < 9 ? 8 : 0) | 2);
        m[13] = 0xff;
        memset(m + 14, 'a' + num, 64);
        size_t len = 14 + 64;
        if (num == 10) { /* Block2 (23 = 11 + 12) with number 9 */
            m[10] = 0xc1;
            m[11] = 9 << 4 | 2;
            len = 12;
        }
        new_address();
        if ((r = mbedtls_ssl_write(ssl, m, len)) < 0) die("write", r);
        do {
            r = mbedtls_ssl_read(ssl, a, sizeof a);
        } while (r == MBEDTLS_ERR_SSL_WANT_READ || (r == 4 && a[1] == 0));
        if (r < 5) {
            printf("upload stopped at %d\n", num);
            return;
        }
        if (num < 9 && a[1] != 95) break;
    }
    printf("upload %d.%02d ends with %c\n", a[1] >> 5, a[1] & 31, a[r - 1]);
}

int main(int argc, char **argv) {
    if (argc < 7) return 2;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context random;
    mbedtls_timing_delay_context timer;
    unsigned char key[64], cid[32];
    size_t key_len = unhex(argv[3], key, sizeof key), cid_len = unhex(argv[4], cid, sizeof cid);
    int suites[2] = { mbedtls_ssl_get_ciphersuite_id(argv[5]), 0 }, r;

    setvbuf(stdout, NULL, _IOLBF, 0);
    server.sin_family = AF_INET;
    server.sin_port = htons((unsigned short) atoi(argv[1]));
    server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    new_address();
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&random);
    if ((r = mbedtls_ctr_drbg_seed(&random, mbedtls_entropy_func, &entropy, NULL, 0)) ||
        (r = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_DATAGRAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT)) ||
        (r = mbedtls_ssl_conf_psk(&conf, key, key_len, (unsigned char *) argv[2], strlen(argv[2]))) ||
        (r = mbedtls_ssl_conf_cid(&conf, cid_len, MBEDTLS_SSL_UNEXPECTED_CID_IGNORE))) die("setup", r);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &random);
    mbedtls_ssl_conf_ciphersuites(&conf, suites);
    mbedtls_ssl_conf_read_timeout(&conf, 3000);
    mbedtls_ssl_conf_handshake_timeout(&conf, 500, 1000);
    if ((r = mbedtls_ssl_setup(&ssl, &conf)) ||
        (r = mbedtls_ssl_set_cid(&ssl, MBEDTLS_SSL_CID_ENABLED, cid, cid_len))) die("setup", r);
    mbedtls_ssl_set_bio(&ssl, NULL, out, NULL, in);
    mbedtls_ssl_set_timer_cb(&ssl, &timer, mbedtls_timing_set_delay, mbedtls_timing_get_delay);
    while ((r = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) die("handshake", r);
    }
    unsigned char theirs[32];
    size_t theirs_len = 0;
    int enabled = 0;
    mbedtls_ssl_get_peer_cid(&ssl, &enabled, theirs, &theirs_len);
    printf("connected %s cid=%d length=%zu\n", mbedtls_ssl_get_ciphersuite(&ssl), enabled, theirs_len);

    for (int i = 6; i < argc; i++) {
        if (!strcmp(argv[i], "get") && i + 1 < argc) {
            get(&ssl, argv[++i]);
        } else if (!strcmp(argv[i], "again")) {
            again(&ssl);
        } else if (!strcmp(argv[i], "upload")) {
            upload(&ssl);
        } else if (!strcmp(argv[i], "sleep") && i + 1 < argc) {
            usleep((useconds_t) atoi(argv[++i]) * 1000);
        } else if (!strcmp(argv[i], "move")) {
            new_address();
        } else if (!strncmp(argv[i], "replay", 6) || !strcmp(argv[i], "damaged")) {
            /* The last record again: from here, from a different address, or with one bit changed. */
            int mine = sock;
            unsigned char copy[sizeof last];
            memcpy(copy, last, last_len);
            if (!strcmp(argv[i], "replay-moved")) new_address();
            if (!strcmp(argv[i], "damaged")) {
                new_address();
                /* A higher sequence number, and a bad tag. */
                copy[9] ^= 0x40;
            }
            send(sock, copy, last_len, 0);
            struct pollfd p = { sock, POLLIN, 0 };
            if (sock != mine) printf("%s %s\n", argv[i], poll(&p, 1, 700) > 0 ? "answered" : "silent");
            sock = mine;
        } else {
            return 2;
        }
    }
    mbedtls_ssl_close_notify(&ssl);
    return 0;
}
