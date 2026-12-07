#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "xdns_bpf.h"
#include "xdns_hash.h"

#define BENCH_CHECK(cond)                                                     \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "BENCH_CHECK failed at %s:%d: %s\n",              \
                    __FILE__, __LINE__, #cond);                               \
            exit(2);                                                          \
        }                                                                     \
    } while (0)

#define XDNS_CTL_TESTING 1
#define XDNS_CTL_TEST_MOCK_BPF 1

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#include "../src/xdns_ctl.c"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* ---------- O(1) Open-Addressed Mock BPF Maps ---------- */
enum bench_map_id {
    BMAP_NONE = 0,
    BMAP_DOMAINS,
    BMAP_IP_SET,
    BMAP_IP_NAME,
    BMAP_IP_TRAFFIC,
    BMAP_CIDR_SET,
};

#define MAX_MOCK_FDS 64
static enum bench_map_id g_fd_map[MAX_MOCK_FDS];

/* Slot states: 0 = empty, 1 = occupied, 2 = tombstone */
struct dom_slot {
    __u64 key;
    __u8 val;
    uint8_t state;
};

struct ip_slot {
    __u32 key;
    __u64 val;
    uint8_t state;
};

struct cidr_slot {
    struct xdns_cidr_key key;
    __u8 val;
    uint8_t state;
};

struct mock_hash_table {
    size_t cap;
    size_t count;
    size_t used_or_tomb;
    __u32 max_entries;
    union {
        struct dom_slot *dom;
        struct ip_slot *ip;
        struct cidr_slot *cidr;
        void *raw;
    } slots;
};

static struct mock_hash_table g_dom_ht;
static struct mock_hash_table g_ip_ht;
static struct mock_hash_table g_cidr_ht;
static size_t g_dom_deletes = 0;
static size_t g_ip_deletes = 0;
static size_t g_cidr_deletes = 0;

static inline uint64_t mix64(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static inline uint32_t mix32(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x;
}

static size_t next_pow2(size_t v)
{
    size_t p = 1024;
    while (p < v)
        p <<= 1;
    return p;
}

static void mock_ht_init(struct mock_hash_table *ht, size_t cap, size_t elem_sz, __u32 max_entries)
{
    free(ht->slots.raw);
    memset(ht, 0, sizeof(*ht));
    ht->cap = cap;
    ht->max_entries = max_entries;
    ht->slots.raw = calloc(cap, elem_sz);
    BENCH_CHECK(ht->slots.raw != NULL);
}

static void mock_maps_reset(size_t expected_n)
{
    size_t cap = next_pow2(expected_n * 4 + 256);
    __u32 max_ent = (__u32)(cap);
    mock_ht_init(&g_dom_ht, cap, sizeof(struct dom_slot), max_ent);
    mock_ht_init(&g_ip_ht, cap, sizeof(struct ip_slot), max_ent);
    mock_ht_init(&g_cidr_ht, cap, sizeof(struct cidr_slot), max_ent);
    g_dom_deletes = 0;
    g_ip_deletes = 0;
    g_cidr_deletes = 0;
}

static void mock_maps_free(void)
{
    free(g_dom_ht.slots.raw);
    free(g_ip_ht.slots.raw);
    free(g_cidr_ht.slots.raw);
    memset(&g_dom_ht, 0, sizeof(g_dom_ht));
    memset(&g_ip_ht, 0, sizeof(g_ip_ht));
    memset(&g_cidr_ht, 0, sizeof(g_cidr_ht));
}

static enum bench_map_id path_to_map_id(const char *p)
{
    if (strstr(p, "xdns_domains")) return BMAP_DOMAINS;
    if (strstr(p, "xdns_ip_set")) return BMAP_IP_SET;
    if (strstr(p, "xdns_ip_name")) return BMAP_IP_NAME;
    if (strstr(p, "xdns_ip_traffic")) return BMAP_IP_TRAFFIC;
    if (strstr(p, "xdns_cidr_set")) return BMAP_CIDR_SET;
    return BMAP_NONE;
}

static int dom_find_slot(__u64 k, size_t *out_idx)
{
    size_t mask = g_dom_ht.cap - 1;
    size_t idx = (size_t)mix64(k) & mask;
    size_t first_tomb = SIZE_MAX;
    for (size_t step = 0; step < g_dom_ht.cap; step++) {
        uint8_t st = g_dom_ht.slots.dom[idx].state;
        if (st == 0) {
            *out_idx = (first_tomb != SIZE_MAX) ? first_tomb : idx;
            return 0;
        }
        if (st == 1 && g_dom_ht.slots.dom[idx].key == k) {
            *out_idx = idx;
            return 1;
        }
        if (st == 2 && first_tomb == SIZE_MAX)
            first_tomb = idx;
        idx = (idx + 1) & mask;
    }
    *out_idx = first_tomb;
    return 0;
}

static int ip_find_slot(__u32 k, size_t *out_idx)
{
    size_t mask = g_ip_ht.cap - 1;
    size_t idx = (size_t)mix32(k) & mask;
    size_t first_tomb = SIZE_MAX;
    for (size_t step = 0; step < g_ip_ht.cap; step++) {
        uint8_t st = g_ip_ht.slots.ip[idx].state;
        if (st == 0) {
            *out_idx = (first_tomb != SIZE_MAX) ? first_tomb : idx;
            return 0;
        }
        if (st == 1 && g_ip_ht.slots.ip[idx].key == k) {
            *out_idx = idx;
            return 1;
        }
        if (st == 2 && first_tomb == SIZE_MAX)
            first_tomb = idx;
        idx = (idx + 1) & mask;
    }
    *out_idx = first_tomb;
    return 0;
}

static inline uint64_t cidr_pack(const struct xdns_cidr_key *k)
{
    return ((uint64_t)k->prefixlen << 32) | (uint64_t)k->addr;
}

static int cidr_find_slot(const struct xdns_cidr_key *k, size_t *out_idx)
{
    size_t mask = g_cidr_ht.cap - 1;
    size_t idx = (size_t)mix64(cidr_pack(k)) & mask;
    size_t first_tomb = SIZE_MAX;
    for (size_t step = 0; step < g_cidr_ht.cap; step++) {
        uint8_t st = g_cidr_ht.slots.cidr[idx].state;
        if (st == 0) {
            *out_idx = (first_tomb != SIZE_MAX) ? first_tomb : idx;
            return 0;
        }
        if (st == 1 &&
            g_cidr_ht.slots.cidr[idx].key.prefixlen == k->prefixlen &&
            g_cidr_ht.slots.cidr[idx].key.addr == k->addr) {
            *out_idx = idx;
            return 1;
        }
        if (st == 2 && first_tomb == SIZE_MAX)
            first_tomb = idx;
        idx = (idx + 1) & mask;
    }
    *out_idx = first_tomb;
    return 0;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static int bpf_sys(int cmd, union bpf_attr *attr)
{
    if (cmd == BPF_OBJ_GET) {
        const char *p = (const char *)(uintptr_t)attr->pathname;
        if (strncmp(p, "/sys/fs/bpf/tc/globals/", 23) != 0) {
            errno = ENOENT;
            return -1;
        }
        enum bench_map_id mid = path_to_map_id(p);
        if (mid == BMAP_NONE) {
            errno = ENOENT;
            return -1;
        }
        int fd = open("/dev/null", O_RDONLY);
        BENCH_CHECK(fd >= 0 && fd < MAX_MOCK_FDS);
        g_fd_map[fd] = mid;
        return fd;
    }

    if (cmd == BPF_OBJ_GET_INFO_BY_FD) {
        int fd = (int)attr->info.bpf_fd;
        if (fd < 0 || fd >= MAX_MOCK_FDS || g_fd_map[fd] == BMAP_NONE) {
            errno = EBADF;
            return -1;
        }
        struct bpf_map_info *info = (struct bpf_map_info *)(uintptr_t)attr->info.info;
        memset(info, 0, sizeof(*info));
        if (g_fd_map[fd] == BMAP_DOMAINS) info->max_entries = g_dom_ht.max_entries;
        else if (g_fd_map[fd] == BMAP_IP_SET) info->max_entries = g_ip_ht.max_entries;
        else if (g_fd_map[fd] == BMAP_CIDR_SET) info->max_entries = g_cidr_ht.max_entries;
        else info->max_entries = 1024;
        return 0;
    }

    int fd = (int)attr->map_fd;
    if (fd < 0 || fd >= MAX_MOCK_FDS || g_fd_map[fd] == BMAP_NONE) {
        errno = EBADF;
        return -1;
    }
    enum bench_map_id mid = g_fd_map[fd];

    if (mid == BMAP_IP_NAME || mid == BMAP_IP_TRAFFIC) {
        if (cmd == BPF_MAP_UPDATE_ELEM || cmd == BPF_MAP_DELETE_ELEM)
            return 0;
        errno = ENOENT;
        return -1;
    }

    if (mid == BMAP_DOMAINS) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            __u64 k;
            __u8 v;
            memcpy(&k, (const void *)(uintptr_t)attr->key, sizeof(k));
            memcpy(&v, (const void *)(uintptr_t)attr->value, sizeof(v));
            size_t idx = 0;
            if (dom_find_slot(k, &idx)) {
                g_dom_ht.slots.dom[idx].val = v;
                return 0;
            }
            if (idx == SIZE_MAX) { errno = ENOSPC; return -1; }
            if (g_dom_ht.slots.dom[idx].state == 0) g_dom_ht.used_or_tomb++;
            g_dom_ht.slots.dom[idx].key = k;
            g_dom_ht.slots.dom[idx].val = v;
            g_dom_ht.slots.dom[idx].state = 1;
            g_dom_ht.count++;
            return 0;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            __u64 k;
            memcpy(&k, (const void *)(uintptr_t)attr->key, sizeof(k));
            size_t idx = 0;
            if (dom_find_slot(k, &idx)) {
                memcpy((void *)(uintptr_t)attr->value, &g_dom_ht.slots.dom[idx].val, sizeof(__u8));
                return 0;
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_DELETE_ELEM) {
            __u64 k;
            memcpy(&k, (const void *)(uintptr_t)attr->key, sizeof(k));
            size_t idx = 0;
            if (dom_find_slot(k, &idx)) {
                g_dom_ht.slots.dom[idx].state = 2;
                g_dom_ht.count--;
                g_dom_deletes++;
                return 0;
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            const __u64 *cur = (const __u64 *)(uintptr_t)attr->key;
            size_t start = 0;
            if (cur) {
                __u64 ck;
                memcpy(&ck, cur, sizeof(ck));
                size_t idx = 0;
                if (dom_find_slot(ck, &idx))
                    start = idx + 1;
                else
                    start = g_dom_ht.cap;
            }
            for (size_t i = start; i < g_dom_ht.cap; i++) {
                if (g_dom_ht.slots.dom[i].state == 1) {
                    memcpy((void *)(uintptr_t)attr->next_key, &g_dom_ht.slots.dom[i].key, sizeof(__u64));
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
    }

    if (mid == BMAP_IP_SET) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            __u32 k;
            __u64 v;
            memcpy(&k, (const void *)(uintptr_t)attr->key, sizeof(k));
            memcpy(&v, (const void *)(uintptr_t)attr->value, sizeof(v));
            size_t idx = 0;
            if (ip_find_slot(k, &idx)) {
                g_ip_ht.slots.ip[idx].val = v;
                return 0;
            }
            if (idx == SIZE_MAX) { errno = ENOSPC; return -1; }
            if (g_ip_ht.slots.ip[idx].state == 0) g_ip_ht.used_or_tomb++;
            g_ip_ht.slots.ip[idx].key = k;
            g_ip_ht.slots.ip[idx].val = v;
            g_ip_ht.slots.ip[idx].state = 1;
            g_ip_ht.count++;
            return 0;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            __u32 k;
            memcpy(&k, (const void *)(uintptr_t)attr->key, sizeof(k));
            size_t idx = 0;
            if (ip_find_slot(k, &idx)) {
                memcpy((void *)(uintptr_t)attr->value, &g_ip_ht.slots.ip[idx].val, sizeof(__u64));
                return 0;
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_DELETE_ELEM) {
            __u32 k;
            memcpy(&k, (const void *)(uintptr_t)attr->key, sizeof(k));
            size_t idx = 0;
            if (ip_find_slot(k, &idx)) {
                g_ip_ht.slots.ip[idx].state = 2;
                g_ip_ht.count--;
                g_ip_deletes++;
                return 0;
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            const __u32 *cur = (const __u32 *)(uintptr_t)attr->key;
            size_t start = 0;
            if (cur) {
                __u32 ck;
                memcpy(&ck, cur, sizeof(ck));
                size_t idx = 0;
                if (ip_find_slot(ck, &idx))
                    start = idx + 1;
                else
                    start = g_ip_ht.cap;
            }
            for (size_t i = start; i < g_ip_ht.cap; i++) {
                if (g_ip_ht.slots.ip[i].state == 1) {
                    memcpy((void *)(uintptr_t)attr->next_key, &g_ip_ht.slots.ip[i].key, sizeof(__u32));
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
    }

    if (mid == BMAP_CIDR_SET) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            struct xdns_cidr_key k;
            __u8 v;
            memcpy(&k, (const void *)(uintptr_t)attr->key, sizeof(k));
            memcpy(&v, (const void *)(uintptr_t)attr->value, sizeof(v));
            size_t idx = 0;
            if (cidr_find_slot(&k, &idx)) {
                g_cidr_ht.slots.cidr[idx].val = v;
                return 0;
            }
            if (idx == SIZE_MAX) { errno = ENOSPC; return -1; }
            if (g_cidr_ht.slots.cidr[idx].state == 0) g_cidr_ht.used_or_tomb++;
            g_cidr_ht.slots.cidr[idx].key = k;
            g_cidr_ht.slots.cidr[idx].val = v;
            g_cidr_ht.slots.cidr[idx].state = 1;
            g_cidr_ht.count++;
            return 0;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            struct xdns_cidr_key k;
            memcpy(&k, (const void *)(uintptr_t)attr->key, sizeof(k));
            size_t idx = 0;
            if (cidr_find_slot(&k, &idx)) {
                memcpy((void *)(uintptr_t)attr->value, &g_cidr_ht.slots.cidr[idx].val, sizeof(__u8));
                return 0;
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_DELETE_ELEM) {
            struct xdns_cidr_key k;
            memcpy(&k, (const void *)(uintptr_t)attr->key, sizeof(k));
            size_t idx = 0;
            if (cidr_find_slot(&k, &idx)) {
                g_cidr_ht.slots.cidr[idx].state = 2;
                g_cidr_ht.count--;
                g_cidr_deletes++;
                return 0;
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            const struct xdns_cidr_key *cur = (const struct xdns_cidr_key *)(uintptr_t)attr->key;
            size_t start = 0;
            if (cur) {
                struct xdns_cidr_key ck;
                memcpy(&ck, cur, sizeof(ck));
                size_t idx = 0;
                if (cidr_find_slot(&ck, &idx))
                    start = idx + 1;
                else
                    start = g_cidr_ht.cap;
            }
            for (size_t i = start; i < g_cidr_ht.cap; i++) {
                if (g_cidr_ht.slots.cidr[i].state == 1) {
                    memcpy((void *)(uintptr_t)attr->next_key, &g_cidr_ht.slots.cidr[i].key, sizeof(struct xdns_cidr_key));
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
    }

    errno = ENOSYS;
    return -1;
}

/* ---------- Timing & Stdout Suppression Helpers ---------- */
static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int g_saved_stdout = -1;
static int g_devnull_fd = -1;

static void silence_stdout_begin(void)
{
    fflush(stdout);
    if (g_saved_stdout < 0)
        g_saved_stdout = dup(STDOUT_FILENO);
    if (g_devnull_fd < 0)
        g_devnull_fd = open("/dev/null", O_WRONLY);
    BENCH_CHECK(g_saved_stdout >= 0 && g_devnull_fd >= 0);
    BENCH_CHECK(dup2(g_devnull_fd, STDOUT_FILENO) >= 0);
}

static void silence_stdout_end(void)
{
    fflush(stdout);
    BENCH_CHECK(dup2(g_saved_stdout, STDOUT_FILENO) >= 0);
}

static uint64_t digest_domains(void)
{
    uint64_t x = 0;
    for (size_t i = 0; i < g_dom_ht.cap; i++) {
        if (g_dom_ht.slots.dom[i].state == 1)
            x ^= mix64(g_dom_ht.slots.dom[i].key ^ ((uint64_t)g_dom_ht.slots.dom[i].val << 1));
    }
    return x;
}

static uint64_t digest_ips(void)
{
    uint64_t x = 0;
    for (size_t i = 0; i < g_ip_ht.cap; i++) {
        if (g_ip_ht.slots.ip[i].state == 1)
            x ^= mix64(((uint64_t)g_ip_ht.slots.ip[i].key) ^ g_ip_ht.slots.ip[i].val);
    }
    return x;
}

static uint64_t digest_cidrs(void)
{
    uint64_t x = 0;
    for (size_t i = 0; i < g_cidr_ht.cap; i++) {
        if (g_cidr_ht.slots.cidr[i].state == 1)
            x ^= mix64(cidr_pack(&g_cidr_ht.slots.cidr[i].key));
    }
    return x;
}

/* ---------- Workload Generators & Runners ---------- */
static void write_ips_file(const char *path, size_t n_ips, size_t n_cidrs)
{
    FILE *fp = fopen(path, "w");
    BENCH_CHECK(fp != NULL);
    fprintf(fp, "# xdns benchmark static_ips (n_ips=%zu, n_cidrs=%zu)\n", n_ips, n_cidrs);
    for (size_t i = 0; i < n_cidrs; i++) {
        unsigned a = 172;
        unsigned b = 16 + (unsigned)((i >> 8) & 0x0f);
        unsigned c = (unsigned)(i & 0xff);
        fprintf(fp, "%u.%u.%u.1/24\n", a, b, c);
        if (i % 10 == 0)
            fprintf(fp, "%u.%u.%u.42/24\n", a, b, c);
    }
    for (size_t i = 0; i < n_ips; i++) {
        unsigned b = (unsigned)((i >> 16) & 0xff);
        unsigned c = (unsigned)((i >> 8) & 0xff);
        unsigned d = (unsigned)(i & 0xff);
        fprintf(fp, "198.%u.%u.%u\n", 18 + b, c, d);
        if (i % 20 == 0)
            fprintf(fp, "198.%u.%u.%u\n", 18 + b, c, d);
    }
    fclose(fp);
}

static void write_domains_file(const char *path, size_t n_domains)
{
    FILE *fp = fopen(path, "w");
    BENCH_CHECK(fp != NULL);
    fprintf(fp, "# xdns benchmark proxy_domains (n=%zu)\n", n_domains);
    for (size_t i = 0; i < n_domains; i++) {
        fprintf(fp, "dom%06zu.example.com\n", i);
        if (i % 20 == 0)
            fprintf(fp, "*.DOM%06zu.Example.COM.\n", i);
    }
    fclose(fp);
}

static void seed_ips_map_for_load(size_t n_ips, size_t n_cidrs)
{
    int fd = bpf_open_map("xdns_ip_set");
    int cfd = bpf_open_map("xdns_cidr_set");
    BENCH_CHECK(fd >= 0 && cfd >= 0);

    __u64 static_ttl = 0xFFFFFFFFFFFFFFFFULL;
    __u64 dyn_ttl = 9999999999ULL;

    size_t half = n_ips / 2;
    for (size_t i = 0; i < half; i++) {
        unsigned b = (unsigned)((i >> 16) & 0xff);
        unsigned c = (unsigned)((i >> 8) & 0xff);
        unsigned d = (unsigned)(i & 0xff);
        __u32 k = htonl((198U << 24) | ((18U + (unsigned)b) << 16) | (c << 8) | d);
        BENCH_CHECK(bpf_map_update(fd, &k, &static_ttl, BPF_ANY) == 0);
    }
    for (size_t i = 0; i < n_ips - half; i++) {
        unsigned b = (unsigned)((i >> 16) & 0xff);
        unsigned c = (unsigned)((i >> 8) & 0xff);
        unsigned d = (unsigned)(i & 0xff);
        __u32 k = htonl((199U << 24) | ((18U + (unsigned)b) << 16) | (c << 8) | d);
        BENCH_CHECK(bpf_map_update(fd, &k, &static_ttl, BPF_ANY) == 0);
    }
    for (size_t i = 0; i < 100; i++) {
        __u32 k = htonl(0x01010000U | (__u32)i);
        BENCH_CHECK(bpf_map_update(fd, &k, &dyn_ttl, BPF_ANY) == 0);
    }

    __u8 cval = 1;
    size_t chalf = n_cidrs / 2;
    for (size_t i = 0; i < chalf; i++) {
        struct xdns_cidr_key ck;
        ck.prefixlen = 24;
        ck.addr = htonl((172U << 24) | ((16U + (__u32)((i >> 8) & 0x0f)) << 16) | ((__u32)(i & 0xff) << 8));
        BENCH_CHECK(bpf_map_update(cfd, &ck, &cval, BPF_ANY) == 0);
    }
    for (size_t i = 0; i < n_cidrs - chalf; i++) {
        struct xdns_cidr_key ck;
        ck.prefixlen = 24;
        ck.addr = htonl((172U << 24) | ((40U + (__u32)((i >> 8) & 0x0f)) << 16) | ((__u32)(i & 0xff) << 8));
        BENCH_CHECK(bpf_map_update(cfd, &ck, &cval, BPF_ANY) == 0);
    }

    close(fd);
    close(cfd);
}

static void seed_domains_map_for_reload(size_t n_domains)
{
    int fd = bpf_open_map("xdns_domains");
    BENCH_CHECK(fd >= 0);
    __u8 val = 1;
    size_t half = n_domains / 2;
    char buf[64];
    for (size_t i = 0; i < half; i++) {
        snprintf(buf, sizeof(buf), "dom%06zu.example.com", i);
        __u64 h = xdns_hash_domain(buf);
        BENCH_CHECK(bpf_map_update(fd, &h, &val, BPF_ANY) == 0);
    }
    for (size_t i = 0; i < n_domains - half; i++) {
        snprintf(buf, sizeof(buf), "stale%06zu.old.org", i);
        __u64 h = xdns_hash_domain(buf);
        BENCH_CHECK(bpf_map_update(fd, &h, &val, BPF_ANY) == 0);
    }
    close(fd);
}

static void run_bench_for_n(const char *tmp_dir, size_t n, int iters, int print_output)
{
    char ips_file[PATH_MAX];
    char dom_file[PATH_MAX];
    snprintf(ips_file, sizeof(ips_file), "%s/ips_%zu.txt", tmp_dir, n);
    snprintf(dom_file, sizeof(dom_file), "%s/dom_%zu.txt", tmp_dir, n);

    size_t n_cidrs = (n >= 256) ? 256 : n;
    write_ips_file(ips_file, n, n_cidrs);
    write_domains_file(dom_file, n);

    double load_ips_total = 0.0;
    double load_dom_total = 0.0;
    double reload_dom_total = 0.0;

    uint64_t ip_sig = 0, cidr_sig = 0, dom_sig = 0, rdom_sig = 0;

    for (int it = 0; it < iters; it++) {
        mock_maps_reset(n);
        seed_ips_map_for_load(n, n_cidrs);
        silence_stdout_begin();
        double t0 = now_ms();
        int rc = cmd_load_ips(ips_file);
        double t1 = now_ms();
        silence_stdout_end();
        BENCH_CHECK(rc == 0);
        BENCH_CHECK(g_ip_ht.count == n + 100);
        BENCH_CHECK(g_cidr_ht.count == n_cidrs);
        BENCH_CHECK(g_ip_deletes == n - (n / 2));
        BENCH_CHECK(g_cidr_deletes == n_cidrs - (n_cidrs / 2));
        load_ips_total += (t1 - t0);
        ip_sig = digest_ips();
        cidr_sig = digest_cidrs();

        mock_maps_reset(n);
        silence_stdout_begin();
        t0 = now_ms();
        rc = cmd_load_domains(dom_file);
        t1 = now_ms();
        silence_stdout_end();
        BENCH_CHECK(rc == 0);
        BENCH_CHECK(g_dom_ht.count == n);
        load_dom_total += (t1 - t0);
        dom_sig = digest_domains();

        mock_maps_reset(n);
        seed_domains_map_for_reload(n);
        silence_stdout_begin();
        t0 = now_ms();
        rc = cmd_reload_domains(dom_file);
        t1 = now_ms();
        silence_stdout_end();
        BENCH_CHECK(rc == 0);
        BENCH_CHECK(g_dom_ht.count == n);
        BENCH_CHECK(g_dom_deletes == n - (n / 2));
        reload_dom_total += (t1 - t0);
        rdom_sig = digest_domains();
    }

    if (print_output) {
        printf("N=%-6zu iters=%-2d | load-ips: %9.3f ms (ip_sig=%016llx cidr_sig=%016llx) | "
               "load-domains: %9.3f ms (dom_sig=%016llx) | reload-domains: %9.3f ms (rdom_sig=%016llx)\n",
               n, iters,
               load_ips_total / iters, (unsigned long long)ip_sig, (unsigned long long)cidr_sig,
               load_dom_total / iters, (unsigned long long)dom_sig,
               reload_dom_total / iters, (unsigned long long)rdom_sig);
        fflush(stdout);
    }

    unlink(ips_file);
    unlink(dom_file);
}

int main(int argc, char **argv)
{
    int iters_1k = 5;
    int iters_10k = 3;
    int iters_50k = 3;
    if (argc >= 2) {
        int v = atoi(argv[1]);
        if (v > 0) {
            iters_1k = v;
            iters_10k = v;
            iters_50k = v;
        }
    }

    char old_cwd[PATH_MAX];
    BENCH_CHECK(getcwd(old_cwd, sizeof(old_cwd)) != NULL);
    char tmp_dir[] = "/tmp/xdns_bench_XXXXXX";
    BENCH_CHECK(mkdtemp(tmp_dir) != NULL);
    BENCH_CHECK(chdir(tmp_dir) == 0);

    printf("xdns-ctl benchmark (mock O(1) BPF maps)\n");
    run_bench_for_n(tmp_dir, 1000, 1, 0); /* untimed warmup */
    run_bench_for_n(tmp_dir, 1000, iters_1k, 1);
    run_bench_for_n(tmp_dir, 10000, iters_10k, 1);
    run_bench_for_n(tmp_dir, 50000, iters_50k, 1);

    mock_maps_free();
    BENCH_CHECK(chdir(old_cwd) == 0);
    rmdir(tmp_dir);
    if (g_saved_stdout >= 0) close(g_saved_stdout);
    if (g_devnull_fd >= 0) close(g_devnull_fd);
    return 0;
}
