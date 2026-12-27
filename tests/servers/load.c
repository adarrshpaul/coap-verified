/* The clients for run.py. It uses no CoAP library, so it is the same for each server.
 *
 *   load PORT THREADS PEERS REQUESTS   Each peer has its own port and waits for its answer before
 *                                      the next request, as RFC 7252 section 4.7 wants (NSTART = 1).
 *   load PORT                          A server that knows only one answer: the cost without CoAP.
 *
 * With more peers than 64 in a thread, the peers take turns, and each one ends after its last request. */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { OPEN = 64, LOST_MS = 1000, FIRST_PORT = 20000 };

/* CON GET /temperature with a token of 4 bytes, and the ACK 2.05 with Content-Format 0. */
static const uint8_t REQUEST[] = "\x44\x01....\0\0\xbbtemperature";
static const uint8_t ANSWER[] = "\x64\x45....\0\0\xc0\xff" "22.3 C";
enum { REQUEST_LEN = sizeof REQUEST - 1, ANSWER_LEN = sizeof ANSWER - 1 };

static struct sockaddr_in server;
static int threads, peers, requests;

typedef struct {
  int done, lost, wrong;
  uint32_t *ns;
} worker;

typedef struct {
  int left;
  uint16_t mid;
  uint64_t sent;
} peer;

static uint64_t now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_nsec;
}

static void number(uint8_t *m, uint16_t mid) {
  m[2] = (uint8_t)(mid >> 8), m[3] = (uint8_t)mid;
  m[4] = m[2], m[5] = m[3], m[6] = 0x5a, m[7] = 0xa5;
}

static int open_peer(void) {
  static _Atomic int next = FIRST_PORT;
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  do {
    int port = next++;
    if (fd < 0 || port > 65000) {
      perror("no free port or socket");
      exit(1);
    }
    a.sin_port = htons((uint16_t)port);
  } while (bind(fd, (struct sockaddr *)&a, sizeof a));
  if (connect(fd, (struct sockaddr *)&server, sizeof server)) {
    perror("connect");
    exit(1);
  }
  return fd;
}

static void ask(int fd, peer *p) {
  uint8_t m[REQUEST_LEN];
  memcpy(m, REQUEST, sizeof m);
  number(m, ++p->mid);
  p->sent = now();
  p->left--;
  send(fd, m, sizeof m, 0); /* An error is a lost request. */
}

static void *work(void *arg) {
  worker *w = arg;
  int mine = peers / threads, each = requests / peers;
  int open = mine < OPEN ? mine : OPEN, waiting = mine - open, active = open;
  struct pollfd fds[OPEN];
  peer all[OPEN];
  for (int i = 0; i < open; i++) {
    fds[i] = (struct pollfd){.fd = open_peer(), .events = POLLIN};
    all[i] = (peer){.left = each};
    ask(fds[i].fd, &all[i]);
  }
  while (active > 0) {
    poll(fds, (nfds_t)open, 100);
    uint64_t t = now();
    for (int i = 0; i < open; i++) {
      if (fds[i].fd < 0) continue;
      peer *p = &all[i];
      if (fds[i].revents) {
        uint8_t in[1500], want[ANSWER_LEN];
        ssize_t n = recv(fds[i].fd, in, sizeof in, MSG_DONTWAIT);
        if (n < 0) continue;
        t = now();
        memcpy(want, ANSWER, sizeof want);
        number(want, p->mid);
        if (n == ANSWER_LEN && !memcmp(in, want, sizeof want)) {
          w->ns[w->done++] = (uint32_t)(t - p->sent);
        } else {
          w->wrong++;
          continue;
        }
      } else if (t > p->sent && t - p->sent > LOST_MS * 1000000ull) {
        w->lost++;
      } else {
        continue;
      }
      if (!p->left) {
        close(fds[i].fd);
        fds[i].fd = -1;
        if (!waiting) {
          active--;
          continue;
        }
        waiting--;
        fds[i].fd = open_peer();
        *p = (peer){.left = each};
      }
      ask(fds[i].fd, p);
    }
  }
  return NULL;
}

static int compare(const void *a, const void *b) {
  uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
  return (x > y) - (x < y);
}

static int only_one_answer(void) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (bind(fd, (struct sockaddr *)&server, sizeof server)) return 1;
  for (;;) {
    uint8_t in[1500], out[ANSWER_LEN];
    struct sockaddr_in from;
    socklen_t len = sizeof from;
    if (recvfrom(fd, in, sizeof in, 0, (struct sockaddr *)&from, &len) < 8) continue;
    memcpy(out, ANSWER, sizeof out);
    memcpy(out + 2, in + 2, 6);
    sendto(fd, out, sizeof out, 0, (struct sockaddr *)&from, len);
  }
}

int main(int argc, char **argv) {
  if (argc != 2 && argc != 5) return 2;
  server.sin_family = AF_INET;
  server.sin_port = htons((uint16_t)atoi(argv[1]));
  server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (argc == 2) return only_one_answer();
  threads = atoi(argv[2]), peers = atoi(argv[3]), requests = atoi(argv[4]);
  /* A peer must not use a message ID two times. */
  if (threads < 1 || peers < threads || peers % threads || requests % peers || requests / peers > 65535) return 2;
  pthread_t ids[threads];
  worker all[threads];
  uint32_t *ns = malloc((size_t)requests * sizeof *ns);
  uint64_t start = now();
  for (int i = 0; i < threads; i++) {
    all[i] = (worker){.ns = ns + (size_t)i * (size_t)(requests / threads)};
    pthread_create(&ids[i], NULL, work, &all[i]);
  }
  int done = 0, lost = 0, wrong = 0;
  for (int i = 0; i < threads; i++) {
    pthread_join(ids[i], NULL);
    memmove(ns + done, all[i].ns, (size_t)all[i].done * sizeof *ns);
    done += all[i].done, lost += all[i].lost, wrong += all[i].wrong;
  }
  double seconds = (double)(now() - start) / 1e9;
  qsort(ns, (size_t)done, sizeof *ns, compare);
  printf("{\"done\":%d,\"lost\":%d,\"wrong\":%d,\"seconds\":%.6f,\"p50_us\":%.1f,\"p99_us\":%.1f}\n", done, lost,
         wrong, seconds, done ? ns[done / 2] / 1e3 : 0, done ? ns[done / 100 * 99] / 1e3 : 0);
  return 0;
}
