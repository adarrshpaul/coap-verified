/* Reads one datagram in hex per line, and writes how libcoap reads it. See run.py. */
#include "../../fuzz/oracle/libcoap.c"
#include <stdio.h>

static size_t be(const uint8_t **p, int n) {
  size_t v = 0;
  while (n--) v = v << 8 | *(*p)++;
  return v;
}
static void hex(const uint8_t **p, size_t n) {
  while (n--) printf("%02x", *(*p)++);
}

int main(void) {
  static char line[8192];
  static uint8_t in[4096], out[65536];
  while (fgets(line, sizeof line, stdin)) {
    size_t n = strcspn(line, "\r\n") / 2;
    for (size_t i = 0; i < n; i++) {
      unsigned b;
      sscanf(line + 2 * i, "%2x", &b);
      in[i] = (uint8_t)b;
    }
    if (!oracle_parse(in, n, out)) {
      puts("error");
      continue;
    }
    const uint8_t *p = out;
    size_t type = be(&p, 1), code = be(&p, 1), mid = be(&p, 2);
    printf("%zu %zu %zu ", type, code, mid);
    hex(&p, be(&p, 4));
    putchar(' ');
    for (int first = 1; be(&p, 1); first = 0) {
      printf("%s%zu=", first ? "" : ",", be(&p, 2));
      hex(&p, be(&p, 4));
    }
    putchar(' ');
    hex(&p, be(&p, 4));
    putchar('\n');
  }
  return 0;
}
