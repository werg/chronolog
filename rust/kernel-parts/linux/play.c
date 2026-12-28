/* Plays with pipes, streams, eventfds, signalfds and epolls on a real Linux, at random, and says after each call what came of it.
   tests/linux.rs does the same with this crate and compares. cc -O1 -pthread play.c && ./a.out <first seed> <episodes> [crowds] */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <unistd.h>

static uint64_t seed;
static unsigned below(unsigned n) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return (seed >> 11) % n; }
static long said(long r) { return r < 0 ? -errno : r; }

enum { NONE, READER, WRITER, STREAM, COUNTER, SIGNALS, EPOLL };
#define MOST 40
static int what[1024], which[1024], many; /* by descriptor: what it is, and which description */
static signed char had_room[1024];
static char bytes[1 << 20];

static int any(int kind) {
    int found = -1, n = 0;
    for (int fd = 3; fd < 1024; fd++) if (what[fd] && (kind == NONE || what[fd] == kind) && below(++n) == 0) found = fd;
    return found;
}
static int fresh(int fd, int kind) { what[fd] = kind; which[fd] = ++many; had_room[fd] = 1; return fd; }
static int open_now(void) { int n = 0; for (int fd = 3; fd < 1024; fd++) n += what[fd] != NONE; return n; }
/* Whether there is room is Linux's own affair: it counts pages, not bytes */
static void room(void) {
    for (int fd = 3; fd < 1024; fd++) if (what[fd] == WRITER || what[fd] == STREAM) {
        struct pollfd p = {fd, POLLOUT, 0};
        poll(&p, 1, 0);
        int is = !!(p.revents & POLLOUT);
        if (is != had_room[fd]) printf("room %d %d\n", fd, had_room[fd] = is);
    }
}
static uint32_t some_events(void) {
    static const uint32_t bits[] = {EPOLLIN, EPOLLIN, EPOLLIN, EPOLLOUT, EPOLLOUT, EPOLLRDHUP, EPOLLPRI, EPOLLRDNORM, EPOLLWRNORM, EPOLLHUP, EPOLLRDBAND, EPOLLWRBAND};
    uint32_t e = 0;
    for (int n = below(8) ? 1 + below(3) : 0; n > 0; n--) e |= bits[below(12)];
    if (below(2)) e |= EPOLLET;
    if (!below(7)) e |= EPOLLONESHOT;
    if (!below(8)) e = (e & (EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLET)) | EPOLLEXCLUSIVE;
    if (!below(20)) e |= EPOLLEXCLUSIVE;
    return e;
}

static void episode(void) {
    int two[2], fd, to;
    static uint64_t data;
    printf("new\n");
    for (int step = 0; step < 150; step++) {
        unsigned k = below(100);
        if (step < 7 || (k < 8 && open_now() < MOST)) switch (step < 7 ? (int)(step % 6) : (int)below(6)) {
            case 0: if (pipe2(two, O_NONBLOCK)) abort(); printf("pipe %d %d\n", fresh(two[0], READER), fresh(two[1], WRITER)); break;
            case 1: if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, two)) abort(); printf("pair %d %d\n", fresh(two[0], STREAM), fresh(two[1], STREAM)); break;
            case 2: { int s = below(2), n = below(3); fd = fresh(eventfd(n, EFD_NONBLOCK | (s ? EFD_SEMAPHORE : 0)), COUNTER); printf("event %d %d %d\n", fd, n, s); break; }
            case 3: case 4: printf("epoll %d\n", fresh(epoll_create1(0), EPOLL)); break;
            case 5: { sigset_t s; sigemptyset(&s); unsigned m = 1 + below(15); for (int i = 0; i < 4; i++) if (m >> i & 1) sigaddset(&s, (int[]){SIGUSR1, SIGUSR2, SIGTERM, SIGSEGV}[i]);
                uint64_t raw; memcpy(&raw, &s, 8); printf("signals %d %llx\n", fresh(signalfd(-1, &s, SFD_NONBLOCK), SIGNALS), (unsigned long long)raw); break; }
        } else if (step >= 20 && k < 12 && open_now() < MOST) {
            if ((fd = any(NONE)) < 0) continue;
            to = dup(fd); what[to] = what[fd]; which[to] = which[fd]; had_room[to] = had_room[fd];
            printf("dup %d %d\n", fd, to);
        } else if (k < 17) {
            if (step < 20 || (fd = any(NONE)) < 0) continue;
            /* A stream that closes over something unread fails for the other side (ECONNRESET), which is no matter of epoll */
            if (what[fd] == STREAM) { long r = said(read(fd, bytes, sizeof bytes)); printf("read %d %zu %ld\n", fd, sizeof bytes, r); room(); }
            close(fd); what[fd] = NONE;
            printf("close %d\n", fd); room();
        } else if (k < 19) {
            if ((fd = any(STREAM)) < 0) continue;
            int how = below(3);
            printf("shut %d %d %ld\n", fd, how, said(shutdown(fd, how))); room();
        } else if (k < 34) {
            fd = any(below(2) ? WRITER : STREAM);
            if (fd < 0) continue;
            int n = below(4) ? 1 + below(3) : 4096, times = below(6) ? 1 : 200; long r;
            for (int i = 0; i < times; i++) { r = said(write(fd, bytes, n)); printf("write %d %d %ld\n", fd, n, r); room(); if (r < 0) break; }
        } else if (k < 48) {
            fd = any(below(2) ? READER : STREAM);
            if (fd < 0) continue;
            int n = below(3) ? 1 + below(3) : 65536, times = below(6) ? 1 : 200; long r;
            for (int i = 0; i < times; i++) { r = said(read(fd, bytes, n)); printf("read %d %d %ld\n", fd, n, r); room(); if (r <= 0) break; }
        } else if (k < 53) {
            if ((fd = any(COUNTER)) < 0) continue;
            uint64_t v = (uint64_t[]){0, 1, 2, UINT64_MAX, UINT64_MAX - 1, UINT64_MAX - 3}[below(6)]; int n = below(12) ? 8 : below(17);
            uint64_t two_of[2] = {v, 0};
            printf("add %d %llu %d %ld\n", fd, (unsigned long long)v, n, said(write(fd, two_of, n)));
        } else if (k < 58) {
            if ((fd = any(COUNTER)) < 0) continue;
            uint64_t v[2] = {0, 0}; int n = below(12) ? 8 : below(17); long r = said(read(fd, v, n));
            printf("take %d %d %ld %llu\n", fd, n, r, (unsigned long long)v[0]);
        } else if (k < 61) {
            int s = (int[]){SIGUSR1, SIGUSR2, SIGTERM, SIGSEGV, SIGHUP}[below(5)];
            printf("kill %d %d\n", s, getpid()); kill(getpid(), s);
        } else if (k < 64) {
            if ((fd = any(SIGNALS)) < 0) continue;
            struct signalfd_siginfo s[5]; int n = below(5) * 128 + below(2) * 5; long r = said(read(fd, s, n));
            printf("sigread %d %d %ld", fd, n, r);
            for (int i = 0; i < r / 128; i++) { printf(" "); for (int b = 0; b < 128; b++) printf("%02x", ((unsigned char *)&s[i])[b]); }
            printf("\n");
        } else if (k < 78 || step < 20) {
            int ep = below(30) ? any(EPOLL) : any(NONE), op = below(2) ? EPOLL_CTL_ADD : 1 + below(3); if (below(60) == 0) op = 7;
            fd = below(40) ? any(below(4) ? NONE : EPOLL) : 900;
            if (ep < 0 || fd < 0) continue;
            struct epoll_event e = {some_events(), {.u64 = ++data}};
            /* An epoll wakes who watches it with IN alone. Who waits for RDNORM and not for IN hears of it only if it was ready when added: we report it whenever it is ready */
            if (what[fd] == EPOLL && e.events & EPOLLRDNORM) e.events |= EPOLLIN;
            printf("ctl %d %d %d %x %llu ", ep, op, fd, e.events, (unsigned long long)data);
            printf("%ld\n", said(epoll_ctl(ep, op, fd, &e)));
        } else if (k < 96) {
            if ((fd = any(EPOLL)) < 0) continue;
            struct epoll_event e[64]; int most = below(3) ? 64 : 1 + below(3); long r = said(epoll_wait(fd, e, most, 0));
            printf("wait %d %d %ld", fd, most, r);
            for (int i = 0; i < r; i++) printf(" %x:%llu", e[i].events, (unsigned long long)e[i].data.u64);
            printf("\n");
        } else {
            if ((fd = any(NONE)) < 0) continue;
            struct pollfd p = {fd, (short)0x23ff, 0};
            poll(&p, 1, 0);
            printf("poll %d %x\n", fd, p.revents);
        }
    }
    for (fd = 3; fd < 1024; fd++) if (what[fd]) { close(fd); what[fd] = NONE; }
    sigset_t all; siginfo_t i; struct timespec none = {0, 0};
    sigfillset(&all);
    while (sigtimedwait(&all, &i, &none) > 0) {}
}

/* Several wait, each at an epoll of its own, for one eventfd: who wakes? */
struct one { int ep; volatile int woke; };
static void *waits(void *p) { struct one *o = p; struct epoll_event e; if (epoll_wait(o->ep, &e, 1, 300) == 1) o->woke = 1; return NULL; }
static void crowd(void) {
    int n = 2 + below(5), fd = eventfd(0, EFD_NONBLOCK);
    struct one all[8]; pthread_t t[8]; int asleep[8];
    printf("crowd");
    for (int i = 0; i < n; i++) {
        struct epoll_event e = {EPOLLIN | (below(3) ? EPOLLEXCLUSIVE : 0) | (below(2) ? EPOLLET : 0), {0}};
        all[i] = (struct one){epoll_create1(0), 0};
        epoll_ctl(all[i].ep, EPOLL_CTL_ADD, fd, &e);
        asleep[i] = below(3) > 0;
        printf(" %x:%d", e.events, asleep[i]);
    }
    for (int i = 0; i < n; i++) if (asleep[i]) pthread_create(&t[i], NULL, waits, &all[i]);
    usleep(40000);
    uint64_t v = 1;
    if (write(fd, &v, 8) != 8) abort();
    printf(" :");
    for (int i = 0; i < n; i++) { if (asleep[i]) pthread_join(t[i], NULL); printf(" %d", all[i].woke); close(all[i].ep); }
    printf("\n");
    close(fd);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    sigset_t s; sigfillset(&s); sigdelset(&s, SIGINT);
    sigprocmask(SIG_BLOCK, &s, NULL);
    for (int fd = 3; fd < 1024; fd++) close(fd);
    unsigned long first = argc > 1 ? strtoul(argv[1], 0, 10) : 1, episodes = argc > 2 ? strtoul(argv[2], 0, 10) : 10, crowds = argc > 3 ? strtoul(argv[3], 0, 10) : 0;
    for (unsigned long i = 0; i < episodes; i++) { seed = (first + i) * 0x9e3779b97f4a7c15ull | 1; printf("# %lu\n", first + i); episode(); }
    seed = first * 0x9e3779b97f4a7c15ull | 1;
    for (unsigned long i = 0; i < crowds; i++) crowd();
    return 0;
}
