/* Linux-only paced UDP generator for vpp-reload.py's private namespaces. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

enum { FLOWS = 8192, PORTS = 509, LIMIT = 256 * 45000 };
static int tx[FLOWS], rx[PORTS], ep;
static struct sockaddr_in dst[PORTS], src;
static uint64_t sent[LIMIT], delay[LIMIT];
static unsigned char seen[LIMIT];

static uint64_t now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) err(1, "clock");
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void enter(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0 || setns(fd, CLONE_NEWNET)) err(1, "enter %s", path);
    close(fd);
}

static int endpoint(struct sockaddr_in *addr, const char *ip, int port)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    addr->sin_family = AF_INET;
    addr->sin_port = htons(port);
    addr->sin_addr.s_addr = inet_addr(ip);
    if (fd < 0 || bind(fd, (struct sockaddr *)addr, sizeof(*addr))) err(1, "bind");
    return fd;
}

static int compare(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void run(int warm, unsigned batch)
{
    unsigned count = 0, received = 0;
    uint64_t start = now(), next = start, end = 0;
    struct epoll_event events[PORTS+1];
    for (;;) {
        uint64_t t = now();
        if (t-start > 45000000000ULL) errx(1, "traffic deadline");
        if (!end && t >= next) {
            if (count > LIMIT-batch) errx(1, "sample limit");
            for (unsigned i = 0; i < batch; i++, count++) {
                unsigned flow = count % FLOWS;
                uint32_t msg[] = { htonl(warm), htonl(count) };
                sent[count] = now();
                if (sendto(tx[flow], msg, sizeof(msg), 0,
                           (struct sockaddr *)&dst[flow%PORTS], sizeof(src)) != sizeof(msg))
                    err(1, "sendto");
            }
            next += 1000000;
            if (warm && count == FLOWS) end = now();
        }
        t = now();
        if (end && t-end >= (received == count ? 50000000ULL : 1000000000ULL)) break;
        int n = epoll_wait(ep, events, PORTS+1, end ? 10 : t >= next ? 0 : 1);
        if (n < 0) err(1, "epoll");
        for (int j = 0; j < n; j++) {
            unsigned k = events[j].data.u32;
            if (k == PORTS) {
                char line[16];
                if (!fgets(line, sizeof(line), stdin) || strcmp(line, "stop\n"))
                    errx(1, "missing stop");
                end = now();
                if (epoll_ctl(ep, EPOLL_CTL_DEL, 0, NULL)) err(1, "stop");
                continue;
            }
            for (;;) {
                struct sockaddr_in peer;
                socklen_t len = sizeof(peer);
                uint32_t msg[2];
                ssize_t size = recvfrom(rx[k], msg, sizeof(msg), MSG_TRUNC,
                                        (struct sockaddr *)&peer, &len);
                if (size < 0 && errno == EAGAIN) break;
                if (size != sizeof(msg)) errx(1, "unexpected datagram size");
                unsigned seq = ntohl(msg[1]), flow = seq % FLOWS;
                if (seq >= count || seen[seq] || ntohl(msg[0]) != (unsigned)warm ||
                    flow%PORTS != k || peer.sin_addr.s_addr != src.sin_addr.s_addr ||
                    ntohs(peer.sin_port) != 20000+flow) errx(1, "invalid sequence %u", seq);
                seen[seq] = 1;
                delay[received++] = now()-sent[seq];
            }
        }
    }
    double rate = count*1e9/(end-start);
    if (!warm) {
        qsort(delay, received, sizeof(delay[0]), compare);
        printf("active=8192 sent=%u received=%u lost=%u pps=%.1f p99_us=%.1f\n",
               count, received, count-received, rate,
               received ? delay[(99ULL*received-1)/100]/1000.0 : -1.0);
    }
    if (received != count || rate < 950*batch || (!warm && count < 2*FLOWS))
        errx(1, "insufficient load or loss: %u/%u %.1f pps", received, count, rate);
    memset(seen, 0, count);
}

int main(void)
{
    const char *dir = getenv("ARCA_TEST_TRAFFIC_DIR"), *value = getenv("VPP_TEST_BATCH");
    int batch = value ? atoi(value) : 16;
    if (!dir || strcmp(dir, "/run/arca-traffic") || batch < 16 || batch > 256)
        errx(1, "requires isolated lab and batch 16..256");
    struct rlimit lim;
    if (getrlimit(RLIMIT_NOFILE, &lim)) err(1, "rlimit");
    if (lim.rlim_cur < 10000) lim.rlim_cur = 10000;
    if (setrlimit(RLIMIT_NOFILE, &lim)) err(1, "rlimit");
    ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN };
    enter("/run/netns/peer2");
    for (int i = 0; i < PORTS; i++) {
        rx[i] = endpoint(&dst[i], "192.0.2.2", 10001+i);
        ev.data.u32 = i;
        if (epoll_ctl(ep, EPOLL_CTL_ADD, rx[i], &ev)) err(1, "epoll add");
    }
    enter("/run/netns/peer1");
    for (int i = 0; i < FLOWS; i++) tx[i] = endpoint(&src, "192.0.1.2", 20000+i);
    run(1, 16);
    puts("READY");
    fflush(stdout);
    char line[16];
    if (!fgets(line, sizeof(line), stdin) || strcmp(line, "start\n")) errx(1, "missing start");
    ev.data.u32 = PORTS;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, 0, &ev)) err(1, "stdin");
    run(0, batch);
}
