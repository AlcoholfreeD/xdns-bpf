#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "xdns_bpf.h"
#include "xdns_hash.h"
#include "xdns_dns_parse.h"

/* ---------- Deterministic PRNG & Seed Logging ---------- */
static uint64_t g_prop_seed = 0x58444E5350524F50ULL;
static uint64_t g_rng_state = 0;

static void prop_rng_init(void)
{
    const char *env = getenv("XDNS_PROP_SEED");
    if (env && env[0] != '\0') {
        char *end = NULL;
        errno = 0;
        unsigned long long parsed = strtoull(env, &end, 0);
        if (errno == 0 && end && *end == '\0')
            g_prop_seed = (uint64_t)parsed;
    }
    g_rng_state = g_prop_seed;
    printf("[prop_xdns] seed=0x%016llx (set XDNS_PROP_SEED=0x%016llx to reproduce)\n",
           (unsigned long long)g_prop_seed, (unsigned long long)g_prop_seed);
    fflush(stdout);
}

static inline uint64_t rng_u64(void)
{
    uint64_t z = (g_rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline uint32_t rng_u32(void)
{
    return (uint32_t)rng_u64();
}

static inline uint32_t rng_range(uint32_t lo, uint32_t hi)
{
    if (hi <= lo)
        return lo;
    return lo + (uint32_t)(rng_u64() % (uint64_t)(hi - lo + 1U));
}

/* ---------- Realloc hook for OOM capacity invariance ---------- */
static void *real_realloc(void *ptr, size_t size)
{
    return realloc(ptr, size);
}

static int g_fail_realloc = 0;

static void *prop_realloc(void *ptr, size_t size)
{
    if (g_fail_realloc)
        return NULL;
    return real_realloc(ptr, size);
}

#define realloc prop_realloc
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
#undef realloc

/* ---------- In-Memory Mock BPF Engine for xdns_ctl ---------- */
enum mock_map_id {
    MAP_NONE = 0,
    MAP_DOMAINS,
    MAP_IP_SET,
    MAP_IP_NAME,
    MAP_IP_TRAFFIC,
    MAP_CIDR_SET,
    MAP_CONFIG,
    MAP_STATS,
    MAP_TCP_SESSIONS,
};

#define MAX_MOCK_FDS 256
static enum mock_map_id g_fd_map[MAX_MOCK_FDS];

struct mock_ip_ent {
    __u32 key;
    __u64 expire_ts;
    int used;
};

struct mock_cidr_ent {
    struct xdns_cidr_key key;
    __u8 val;
    int used;
};

struct mock_dom_ent {
    __u64 key;
    __u8 val;
    int used;
};

#define MOCK_CAP 4096
static struct mock_dom_ent g_dom_map[MOCK_CAP];
static int g_dom_delete_calls = 0;
static int g_min_active_domains_seen = 0;
static int g_track_domain_churn = 0;
static __u64 g_tracked_retained_keys[MOCK_CAP];
static int g_tracked_retained_count = 0;
static int g_retained_key_dropped = 0;

static struct mock_ip_ent g_ip_map[MOCK_CAP];
static struct mock_cidr_ent g_cidr_map[MOCK_CAP];
static struct xdns_config g_cfg_map;

static int mock_active_domains_count(void)
{
    int cnt = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (g_dom_map[i].used)
            cnt++;
    }
    return cnt;
}

static void mock_ctl_reset(void)
{
    memset(g_fd_map, 0, sizeof(g_fd_map));
    memset(g_dom_map, 0, sizeof(g_dom_map));
    g_dom_delete_calls = 0;
    g_min_active_domains_seen = 0;
    g_track_domain_churn = 0;
    g_tracked_retained_count = 0;
    g_retained_key_dropped = 0;
    memset(g_ip_map, 0, sizeof(g_ip_map));
    memset(g_cidr_map, 0, sizeof(g_cidr_map));
    memset(&g_cfg_map, 0, sizeof(g_cfg_map));
    g_fail_realloc = 0;
}

static enum mock_map_id path_to_map_id(const char *p)
{
    if (strstr(p, "xdns_domains")) return MAP_DOMAINS;
    if (strstr(p, "xdns_ip_set")) return MAP_IP_SET;
    if (strstr(p, "xdns_ip_name")) return MAP_IP_NAME;
    if (strstr(p, "xdns_ip_traffic")) return MAP_IP_TRAFFIC;
    if (strstr(p, "xdns_cidr_set")) return MAP_CIDR_SET;
    if (strstr(p, "xdns_config_map")) return MAP_CONFIG;
    if (strstr(p, "xdns_stats_map")) return MAP_STATS;
    if (strstr(p, "xdns_tcp_sessions")) return MAP_TCP_SESSIONS;
    return MAP_NONE;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static int bpf_sys(int cmd, union bpf_attr *attr)
{
    if (cmd == BPF_OBJ_GET) {
        const char *p = (const char *)(uintptr_t)attr->pathname;
        enum mock_map_id mid = path_to_map_id(p);
        if (mid == MAP_NONE) {
            errno = ENOENT;
            return -1;
        }
        int fd = open("/dev/null", O_RDONLY);
        assert(fd >= 0 && fd < MAX_MOCK_FDS);
        g_fd_map[fd] = mid;
        return fd;
    }

    if (cmd == BPF_OBJ_GET_INFO_BY_FD) {
        int fd = (int)attr->info.bpf_fd;
        if (fd < 0 || fd >= MAX_MOCK_FDS || g_fd_map[fd] == MAP_NONE) {
            errno = EBADF;
            return -1;
        }
        struct bpf_map_info *info = (struct bpf_map_info *)(uintptr_t)attr->info.info;
        memset(info, 0, sizeof(*info));
        info->max_entries = MOCK_CAP;
        return 0;
    }

    int fd = (int)attr->map_fd;
    if (fd < 0 || fd >= MAX_MOCK_FDS || g_fd_map[fd] == MAP_NONE) {
        errno = EBADF;
        return -1;
    }
    enum mock_map_id mid = g_fd_map[fd];

    if (mid == MAP_CONFIG) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            g_cfg_map = *(const struct xdns_config *)(uintptr_t)attr->value;
            return 0;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            *(struct xdns_config *)(uintptr_t)attr->value = g_cfg_map;
            return 0;
        }
    }

    if (mid == MAP_IP_NAME || mid == MAP_IP_TRAFFIC) {
        if (cmd == BPF_MAP_UPDATE_ELEM || cmd == BPF_MAP_DELETE_ELEM)
            return 0;
        errno = ENOENT;
        return -1;
    }

    if (mid == MAP_DOMAINS) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            __u64 k = *(__u64 *)(uintptr_t)attr->key;
            __u8 v = *(__u8 *)(uintptr_t)attr->value;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_dom_map[i].used && g_dom_map[i].key == k) {
                    g_dom_map[i].val = v;
                    return 0;
                }
            }
            for (int i = 0; i < MOCK_CAP; i++) {
                if (!g_dom_map[i].used) {
                    g_dom_map[i].used = 1;
                    g_dom_map[i].key = k;
                    g_dom_map[i].val = v;
                    return 0;
                }
            }
            errno = ENOSPC;
            return -1;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            __u64 k = *(__u64 *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_dom_map[i].used && g_dom_map[i].key == k) {
                    *(__u8 *)(uintptr_t)attr->value = g_dom_map[i].val;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_DELETE_ELEM) {
            __u64 k = *(__u64 *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_dom_map[i].used && g_dom_map[i].key == k) {
                    if (g_track_domain_churn) {
                        for (int r = 0; r < g_tracked_retained_count; r++) {
                            if (g_tracked_retained_keys[r] == k)
                                g_retained_key_dropped = 1;
                        }
                    }
                    g_dom_map[i].used = 0;
                    g_dom_delete_calls++;
                    int cur_cnt = mock_active_domains_count();
                    if (cur_cnt < g_min_active_domains_seen)
                        g_min_active_domains_seen = cur_cnt;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            const __u64 *cur = (const __u64 *)(uintptr_t)attr->key;
            int start = 0;
            if (cur) {
                start = MOCK_CAP;
                for (int i = 0; i < MOCK_CAP; i++) {
                    if (g_dom_map[i].used && g_dom_map[i].key == *cur) {
                        start = i + 1;
                        break;
                    }
                }
            }
            for (int i = start; i < MOCK_CAP; i++) {
                if (g_dom_map[i].used) {
                    *(__u64 *)(uintptr_t)attr->next_key = g_dom_map[i].key;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
    }

    if (mid == MAP_IP_SET) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            __u32 k = *(__u32 *)(uintptr_t)attr->key;
            __u64 v = *(__u64 *)(uintptr_t)attr->value;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_ip_map[i].used && g_ip_map[i].key == k) {
                    g_ip_map[i].expire_ts = v;
                    return 0;
                }
            }
            for (int i = 0; i < MOCK_CAP; i++) {
                if (!g_ip_map[i].used) {
                    g_ip_map[i].used = 1;
                    g_ip_map[i].key = k;
                    g_ip_map[i].expire_ts = v;
                    return 0;
                }
            }
            errno = ENOSPC;
            return -1;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            __u32 k = *(__u32 *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_ip_map[i].used && g_ip_map[i].key == k) {
                    *(__u64 *)(uintptr_t)attr->value = g_ip_map[i].expire_ts;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_DELETE_ELEM) {
            __u32 k = *(__u32 *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_ip_map[i].used && g_ip_map[i].key == k) {
                    g_ip_map[i].used = 0;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            const __u32 *cur = (const __u32 *)(uintptr_t)attr->key;
            int start = 0;
            if (cur) {
                start = MOCK_CAP;
                for (int i = 0; i < MOCK_CAP; i++) {
                    if (g_ip_map[i].used && g_ip_map[i].key == *cur) {
                        start = i + 1;
                        break;
                    }
                }
            }
            for (int i = start; i < MOCK_CAP; i++) {
                if (g_ip_map[i].used) {
                    *(__u32 *)(uintptr_t)attr->next_key = g_ip_map[i].key;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
    }

    if (mid == MAP_CIDR_SET) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            const struct xdns_cidr_key *k = (const struct xdns_cidr_key *)(uintptr_t)attr->key;
            __u8 v = *(__u8 *)(uintptr_t)attr->value;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_cidr_map[i].used &&
                    g_cidr_map[i].key.prefixlen == k->prefixlen &&
                    g_cidr_map[i].key.addr == k->addr) {
                    g_cidr_map[i].val = v;
                    return 0;
                }
            }
            for (int i = 0; i < MOCK_CAP; i++) {
                if (!g_cidr_map[i].used) {
                    g_cidr_map[i].used = 1;
                    g_cidr_map[i].key = *k;
                    g_cidr_map[i].val = v;
                    return 0;
                }
            }
            errno = ENOSPC;
            return -1;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            const struct xdns_cidr_key *k = (const struct xdns_cidr_key *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_cidr_map[i].used &&
                    g_cidr_map[i].key.prefixlen == k->prefixlen &&
                    g_cidr_map[i].key.addr == k->addr) {
                    *(__u8 *)(uintptr_t)attr->value = g_cidr_map[i].val;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_DELETE_ELEM) {
            const struct xdns_cidr_key *k = (const struct xdns_cidr_key *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_cidr_map[i].used &&
                    g_cidr_map[i].key.prefixlen == k->prefixlen &&
                    g_cidr_map[i].key.addr == k->addr) {
                    g_cidr_map[i].used = 0;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            const struct xdns_cidr_key *cur = (const struct xdns_cidr_key *)(uintptr_t)attr->key;
            int start = 0;
            if (cur) {
                start = MOCK_CAP;
                for (int i = 0; i < MOCK_CAP; i++) {
                    if (g_cidr_map[i].used &&
                        g_cidr_map[i].key.prefixlen == cur->prefixlen &&
                        g_cidr_map[i].key.addr == cur->addr) {
                        start = i + 1;
                        break;
                    }
                }
            }
            for (int i = start; i < MOCK_CAP; i++) {
                if (g_cidr_map[i].used) {
                    *(struct xdns_cidr_key *)(uintptr_t)attr->next_key = g_cidr_map[i].key;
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

/* ---------- Userspace Mock-BPF Engine for xdns_bpf.c ---------- */
#define XDNS_USERSPACE_BPF_TEST 1
#define __uint(name, val) int (*name)[val]
#define __type(name, val) __typeof__(val) *name
#define SEC(name) __attribute__((unused))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif
#define bpf_htons(x) htons(x)
#define bpf_ntohs(x) ntohs(x)
#define bpf_htonl(x) htonl(x)
#define bpf_ntohl(x) ntohl(x)

struct mock_btf_entry {
    const void *map_ptr;
    size_t key_size;
    size_t val_size;
    unsigned char *key;
    unsigned char *val;
    struct mock_btf_entry *next;
};

struct mock_btf_array {
    const void *map_ptr;
    uint32_t max_entries;
    size_t val_size;
    unsigned char *slots;
    struct mock_btf_array *next;
};

#define MOCK_BTF_BUCKETS 1024
static struct mock_btf_entry *g_btf_buckets[MOCK_BTF_BUCKETS];
static struct mock_btf_array *g_btf_arrays = NULL;
static __u64 g_mock_ktime_ns = 10000000000ULL;
static __u32 g_mock_prandom_u32 = 12345U;
static __u64 g_mock_socket_cookie = 0xCAFEBABE0001ULL;

static unsigned char *g_skb_buf_a = NULL;
static unsigned char *g_skb_buf_b = NULL;
static unsigned char *g_skb_backing = NULL;
static __u32 g_skb_backing_len = 0;
static int g_skb_pull_count = 0;
static int g_skb_pull_fail = 0;

struct mock_csum_call {
    __u32 offset;
    __u64 from;
    __u64 to;
    __u64 flags;
};

#define MAX_CSUM_CALLS 64
static struct mock_csum_call g_l3_csum_calls[MAX_CSUM_CALLS];
static int g_l3_csum_count = 0;
static struct mock_csum_call g_l4_csum_calls[MAX_CSUM_CALLS];
static int g_l4_csum_count = 0;

static size_t mock_btf_bucket_idx(const void *map_ptr, const void *key, size_t key_size)
{
    uint64_t h = (uintptr_t)map_ptr * 11400714819323198485ULL;
    const unsigned char *p = (const unsigned char *)key;
    for (size_t i = 0; i < key_size; i++)
        h = (h ^ p[i]) * 1099511628211ULL;
    return (size_t)(h % MOCK_BTF_BUCKETS);
}

static void mock_btf_reset(void)
{
    for (size_t i = 0; i < MOCK_BTF_BUCKETS; i++) {
        struct mock_btf_entry *e = g_btf_buckets[i];
        while (e) {
            struct mock_btf_entry *nx = e->next;
            free(e->key);
            free(e->val);
            free(e);
            e = nx;
        }
        g_btf_buckets[i] = NULL;
    }
    struct mock_btf_array *a = g_btf_arrays;
    while (a) {
        struct mock_btf_array *nx = a->next;
        free(a->slots);
        free(a);
        a = nx;
    }
    g_btf_arrays = NULL;
    g_l3_csum_count = 0;
    g_l4_csum_count = 0;
    g_skb_pull_count = 0;
    g_skb_pull_fail = 0;
    g_skb_backing = NULL;
    g_skb_backing_len = 0;
}

static struct mock_btf_array *mock_btf_get_array(const void *map_ptr, uint32_t max_entries, size_t val_size)
{
    for (struct mock_btf_array *a = g_btf_arrays; a; a = a->next) {
        if (a->map_ptr == map_ptr)
            return a;
    }
    struct mock_btf_array *a = calloc(1, sizeof(*a));
    assert(a != NULL);
    a->map_ptr = map_ptr;
    a->max_entries = max_entries;
    a->val_size = val_size;
    a->slots = calloc(max_entries ? max_entries : 1, val_size);
    assert(a->slots != NULL);
    a->next = g_btf_arrays;
    g_btf_arrays = a;
    return a;
}

static int mock_lpm_prefix_match(const unsigned char *stored_data, uint32_t stored_plen,
                                 const unsigned char *query_data, uint32_t query_plen,
                                 size_t addr_bytes)
{
    if (stored_plen > query_plen || stored_plen > addr_bytes * 8U)
        return 0;
    uint32_t full_bytes = stored_plen / 8U;
    uint32_t rem_bits = stored_plen % 8U;
    if (full_bytes > 0 && memcmp(stored_data, query_data, full_bytes) != 0)
        return 0;
    if (rem_bits > 0) {
        unsigned char mask = (unsigned char)(0xFFU << (8U - rem_bits));
        if ((stored_data[full_bytes] & mask) != (query_data[full_bytes] & mask))
            return 0;
    }
    return 1;
}

static void *mock_btf_map_lookup(const void *map_ptr, int map_type, uint32_t max_entries,
                                 size_t key_size, size_t val_size, const void *key)
{
    if (map_type == BPF_MAP_TYPE_ARRAY || map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
        uint32_t idx = *(const uint32_t *)key;
        if (idx >= max_entries)
            return NULL;
        struct mock_btf_array *a = mock_btf_get_array(map_ptr, max_entries, val_size);
        return a->slots + ((size_t)idx * val_size);
    }

    if (map_type == BPF_MAP_TYPE_LPM_TRIE) {
        assert(key_size > 4);
        uint32_t q_plen = *(const uint32_t *)key;
        const unsigned char *q_data = (const unsigned char *)key + 4;
        struct mock_btf_entry *best = NULL;
        uint32_t best_plen = 0;
        for (size_t b = 0; b < MOCK_BTF_BUCKETS; b++) {
            for (struct mock_btf_entry *e = g_btf_buckets[b]; e; e = e->next) {
                if (e->map_ptr != map_ptr)
                    continue;
                uint32_t e_plen = *(const uint32_t *)e->key;
                const unsigned char *e_data = e->key + 4;
                if (mock_lpm_prefix_match(e_data, e_plen, q_data, q_plen, key_size - 4)) {
                    if (!best || e_plen >= best_plen) {
                        best = e;
                        best_plen = e_plen;
                    }
                }
            }
        }
        return best ? best->val : NULL;
    }

    size_t b = mock_btf_bucket_idx(map_ptr, key, key_size);
    for (struct mock_btf_entry *e = g_btf_buckets[b]; e; e = e->next) {
        if (e->map_ptr == map_ptr && e->key_size == key_size &&
            memcmp(e->key, key, key_size) == 0)
            return e->val;
    }
    return NULL;
}

static long mock_btf_map_update(const void *map_ptr, int map_type, uint32_t max_entries,
                                size_t key_size, size_t val_size,
                                const void *key, const void *val, __u64 flags)
{
    if (map_type == BPF_MAP_TYPE_ARRAY || map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
        uint32_t idx = *(const uint32_t *)key;
        if (idx >= max_entries)
            return -EINVAL;
        struct mock_btf_array *a = mock_btf_get_array(map_ptr, max_entries, val_size);
        memcpy(a->slots + ((size_t)idx * val_size), val, val_size);
        return 0;
    }

    size_t b = mock_btf_bucket_idx(map_ptr, key, key_size);
    for (struct mock_btf_entry *e = g_btf_buckets[b]; e; e = e->next) {
        if (e->map_ptr == map_ptr && e->key_size == key_size &&
            memcmp(e->key, key, key_size) == 0) {
            if (flags == BPF_NOEXIST)
                return -EEXIST;
            memcpy(e->val, val, val_size);
            return 0;
        }
    }
    if (flags == BPF_EXIST)
        return -ENOENT;

    struct mock_btf_entry *ne = calloc(1, sizeof(*ne));
    assert(ne != NULL);
    ne->map_ptr = map_ptr;
    ne->key_size = key_size;
    ne->val_size = val_size;
    ne->key = malloc(key_size);
    ne->val = malloc(val_size);
    assert(ne->key != NULL && ne->val != NULL);
    memcpy(ne->key, key, key_size);
    memcpy(ne->val, val, val_size);
    ne->next = g_btf_buckets[b];
    g_btf_buckets[b] = ne;
    return 0;
}

static long mock_btf_map_delete(const void *map_ptr, int map_type, size_t key_size, const void *key)
{
    (void)map_type;
    size_t b = mock_btf_bucket_idx(map_ptr, key, key_size);
    struct mock_btf_entry **pp = &g_btf_buckets[b];
    while (*pp) {
        struct mock_btf_entry *e = *pp;
        if (e->map_ptr == map_ptr && e->key_size == key_size &&
            memcmp(e->key, key, key_size) == 0) {
            *pp = e->next;
            free(e->key);
            free(e->val);
            free(e);
            return 0;
        }
        pp = &e->next;
    }
    return -ENOENT;
}

#define bpf_map_lookup_elem(_m, _k) \
    mock_btf_map_lookup((const void *)(_m), \
        (int)(sizeof(*(_m)->type) / sizeof(int)), \
        (uint32_t)(sizeof(*(_m)->max_entries) / sizeof(int)), \
        sizeof(*(_m)->key), sizeof(*(_m)->value), (const void *)(_k))

#define bpf_map_update_elem(_m, _k, _v, _fl) \
    mock_btf_map_update((const void *)(_m), \
        (int)(sizeof(*(_m)->type) / sizeof(int)), \
        (uint32_t)(sizeof(*(_m)->max_entries) / sizeof(int)), \
        sizeof(*(_m)->key), sizeof(*(_m)->value), \
        (const void *)(_k), (const void *)(_v), (__u64)(_fl))

#define bpf_map_delete_elem(_m, _k) \
    mock_btf_map_delete((const void *)(_m), \
        (int)(sizeof(*(_m)->type) / sizeof(int)), \
        sizeof(*(_m)->key), (const void *)(_k))

static __u64 bpf_ktime_get_ns(void)
{
    return g_mock_ktime_ns;
}

static __u32 bpf_get_prandom_u32(void)
{
    return g_mock_prandom_u32++;
}

static __u64 bpf_get_socket_cookie(const void *ctx)
{
    (void)ctx;
    return g_mock_socket_cookie;
}

static long bpf_skb_pull_data(struct __sk_buff *skb, __u32 len)
{
    if (g_skb_pull_fail || !g_skb_backing || len == 0 || len > g_skb_backing_len)
        return -EINVAL;
    memcpy(g_skb_buf_b, g_skb_backing, len);
    skb->data = (__u32)(uintptr_t)g_skb_buf_b;
    skb->data_end = (__u32)(uintptr_t)(g_skb_buf_b + len);
    g_skb_pull_count++;
    return 0;
}

static long bpf_l3_csum_replace(struct __sk_buff *skb, __u32 offset,
                                __u64 from, __u64 to, __u64 flags)
{
    (void)skb;
    if (g_l3_csum_count < MAX_CSUM_CALLS) {
        g_l3_csum_calls[g_l3_csum_count].offset = offset;
        g_l3_csum_calls[g_l3_csum_count].from = from;
        g_l3_csum_calls[g_l3_csum_count].to = to;
        g_l3_csum_calls[g_l3_csum_count].flags = flags;
        g_l3_csum_count++;
    }
    return 0;
}

static long bpf_l4_csum_replace(struct __sk_buff *skb, __u32 offset,
                                __u64 from, __u64 to, __u64 flags)
{
    (void)skb;
    if (g_l4_csum_count < MAX_CSUM_CALLS) {
        g_l4_csum_calls[g_l4_csum_count].offset = offset;
        g_l4_csum_calls[g_l4_csum_count].from = from;
        g_l4_csum_calls[g_l4_csum_count].to = to;
        g_l4_csum_calls[g_l4_csum_count].flags = flags;
        g_l4_csum_count++;
    }
    return 0;
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#include "../src/xdns_bpf.c"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* ---------- Shared Helpers ---------- */
static int g_saved_stdout = -1;
static int g_saved_stderr = -1;
static int g_devnull_fd = -1;

static void silence_stdio_begin(void)
{
    fflush(stdout);
    fflush(stderr);
    if (g_saved_stdout < 0)
        g_saved_stdout = dup(STDOUT_FILENO);
    if (g_saved_stderr < 0)
        g_saved_stderr = dup(STDERR_FILENO);
    if (g_devnull_fd < 0)
        g_devnull_fd = open("/dev/null", O_WRONLY);
    assert(g_saved_stdout >= 0 && g_saved_stderr >= 0 && g_devnull_fd >= 0);
    assert(dup2(g_devnull_fd, STDOUT_FILENO) >= 0);
    assert(dup2(g_devnull_fd, STDERR_FILENO) >= 0);
}

static void silence_stdio_end(void)
{
    fflush(stdout);
    fflush(stderr);
    assert(dup2(g_saved_stdout, STDOUT_FILENO) >= 0);
    assert(dup2(g_saved_stderr, STDERR_FILENO) >= 0);
}

static void init_skb_buffers(void)
{
    if (!g_skb_buf_a) {
        int flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_32BIT
        flags |= MAP_32BIT;
#endif
        g_skb_buf_a = mmap((void *)0x20000000ULL, 8192, PROT_READ | PROT_WRITE, flags, -1, 0);
        g_skb_buf_b = mmap((void *)0x20010000ULL, 8192, PROT_READ | PROT_WRITE, flags, -1, 0);
        if (g_skb_buf_a == MAP_FAILED || g_skb_buf_b == MAP_FAILED) {
            if (g_skb_buf_a != MAP_FAILED) munmap(g_skb_buf_a, 8192);
            if (g_skb_buf_b != MAP_FAILED) munmap(g_skb_buf_b, 8192);
            g_skb_buf_a = mmap(NULL, 8192, PROT_READ | PROT_WRITE, flags, -1, 0);
            g_skb_buf_b = mmap(NULL, 8192, PROT_READ | PROT_WRITE, flags, -1, 0);
        }
        assert(g_skb_buf_a != MAP_FAILED && g_skb_buf_b != MAP_FAILED);
        assert((uintptr_t)g_skb_buf_a + 8192 <= 0xFFFFFFFFULL);
        assert((uintptr_t)g_skb_buf_b + 8192 <= 0xFFFFFFFFULL);
    }
    memset(g_skb_buf_a, 0, 8192);
    memset(g_skb_buf_b, 0, 8192);
}

static void free_skb_buffers(void)
{
    if (g_skb_buf_a) {
        munmap(g_skb_buf_a, 8192);
        g_skb_buf_a = NULL;
    }
    if (g_skb_buf_b) {
        munmap(g_skb_buf_b, 8192);
        g_skb_buf_b = NULL;
    }
}

static void setup_mock_skb(struct __sk_buff *skb, const unsigned char *pkt,
                           __u32 full_len, __u32 linear_len)
{
    memset(skb, 0, sizeof(*skb));
    memcpy(g_skb_buf_a, pkt, full_len);
    g_skb_backing = g_skb_buf_a;
    g_skb_backing_len = full_len;
    skb->len = full_len;
    skb->data = (__u32)(uintptr_t)g_skb_buf_a;
    skb->data_end = (__u32)(uintptr_t)(g_skb_buf_a + linear_len);
}

static size_t build_eth_ipv4(unsigned char *buf, __u8 ihl, __u16 frag_off,
                             __u8 proto, __u32 saddr, __u32 daddr, size_t l4_len)
{
    size_t ip_hdr_len = (size_t)ihl * 4U;
    memset(buf, 0, 14 + ip_hdr_len);
    struct ethhdr *eth = (struct ethhdr *)buf;
    eth->h_proto = htons(ETH_P_IP);
    struct iphdr *ip = (struct iphdr *)(buf + 14);
    ip->version = 4;
    ip->ihl = ihl;
    ip->tot_len = htons((__u16)(ip_hdr_len + l4_len));
    ip->frag_off = frag_off;
    ip->ttl = 64;
    ip->protocol = proto;
    ip->saddr = saddr;
    ip->daddr = daddr;
    return 14 + ip_hdr_len;
}

static size_t encode_wire_name(const char *dotname, unsigned char *out, size_t cap)
{
    size_t pos = 0;
    const char *p = dotname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        assert(len > 0 && len <= 63);
        assert(pos + 1 + len + 1 <= cap);
        out[pos++] = (unsigned char)len;
        memcpy(out + pos, p, len);
        pos += len;
        if (!dot)
            break;
        p = dot + 1;
    }
    assert(pos + 1 <= cap);
    out[pos++] = 0;
    return pos;
}

static size_t append_rr(unsigned char *buf, size_t off,
                        const unsigned char *name, size_t name_len,
                        __u16 type, __u16 cls, __u32 ttl,
                        const unsigned char *rdata, __u16 rdlen)
{
    memcpy(buf + off, name, name_len);
    off += name_len;
    buf[off++] = (unsigned char)(type >> 8);
    buf[off++] = (unsigned char)(type & 0xff);
    buf[off++] = (unsigned char)(cls >> 8);
    buf[off++] = (unsigned char)(cls & 0xff);
    buf[off++] = (unsigned char)(ttl >> 24);
    buf[off++] = (unsigned char)(ttl >> 16);
    buf[off++] = (unsigned char)(ttl >> 8);
    buf[off++] = (unsigned char)(ttl & 0xff);
    buf[off++] = (unsigned char)(rdlen >> 8);
    buf[off++] = (unsigned char)(rdlen & 0xff);
    if (rdlen > 0) {
        memcpy(buf + off, rdata, rdlen);
        off += rdlen;
    }
    return off;
}

static void seed_default_bpf_config(struct xdns_config *out_cfg)
{
    struct xdns_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.xkcp_dns_ip = htonl(0x7F000001U);
    cfg.xkcp_dns_port = htons(5353);
    cfg.xkcp_tcp_ip = htonl(0xC0A80801U);
    cfg.xkcp_tcp_port = htons(12345);
    cfg.xkcp_udp_ip = htonl(0xC0A80801U);
    cfg.xkcp_udp_port = htons(12346);
    cfg.enabled = 1;
    __u32 k0 = 0;
    assert(bpf_map_update_elem(&xdns_config_map, &k0, &cfg, BPF_ANY) == 0);
    if (out_cfg)
        *out_cfg = cfg;
}

static char rand_label_char(int allow_hyphen, int force_lower)
{
    static const char alnum[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    static const char lower[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    if (allow_hyphen && (rng_u32() % 10U) == 0U)
        return '-';
    if (force_lower)
        return lower[rng_u32() % (sizeof(lower) - 1U)];
    return alnum[rng_u32() % (sizeof(alnum) - 1U)];
}

static void gen_random_rfc1035_domain(char *out, size_t cap,
                                      uint32_t min_labels, uint32_t max_labels,
                                      uint32_t max_label_len, uint32_t max_total_len,
                                      int force_lower)
{
    assert(cap >= max_total_len + 1U);
    uint32_t nlabels = rng_range(min_labels, max_labels);
    size_t pos = 0;
    for (uint32_t l = 0; l < nlabels; l++) {
        uint32_t rem_labels = nlabels - l - 1U;
        uint32_t min_reserved = rem_labels * 2U; /* dot + 1 char per remaining label */
        if (pos + (l > 0 ? 1U : 0U) + min_reserved >= max_total_len)
            break;
        uint32_t avail = max_total_len - (uint32_t)pos - (l > 0 ? 1U : 0U) - min_reserved;
        uint32_t cap_len = (avail < max_label_len) ? avail : max_label_len;
        if (cap_len < 1U)
            break;
        uint32_t llen = rng_range(1U, cap_len);
        if (l > 0)
            out[pos++] = '.';
        for (uint32_t i = 0; i < llen; i++) {
            int allow_hyphen = (i > 0 && i + 1U < llen);
            out[pos++] = rand_label_char(allow_hyphen, force_lower);
        }
    }
    if (pos == 0) {
        out[pos++] = 'a';
    }
    out[pos] = '\0';
}

static void str_tolower_ascii(const char *in, char *out, size_t cap)
{
    size_t i = 0;
    for (; in[i] != '\0' && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c >= 'A' && c <= 'Z')
            c = (unsigned char)(c + ('a' - 'A'));
        out[i] = (char)c;
    }
    out[i] = '\0';
}

/* ---------- Property 1: Fixed-Width Map ABI Invariants ---------- */
/* Commits: 0d1f91f, c359182, 030f67f, c13024f */
static void prop_01_abi_layout_invariants(void)
{
    /* Verify zero implicit padding across all 13 ABI structs (sum of field sizes == sizeof) */
    size_t sum_session_key = sizeof(__u32) + sizeof(__u16) + sizeof(__u16);
    size_t sum_session_val = sizeof(__u32) + sizeof(__u16) + sizeof(__u16) + sizeof(__u64) + sizeof(__u64);
    size_t sum_tcp_key = sizeof(__u32) + sizeof(__u16) + sizeof(__u16);
    size_t sum_tcp_val = sizeof(__u32) + sizeof(__u16) + sizeof(__u16) + 3 * sizeof(__u64) + 4 * sizeof(__u32);
    size_t sum_udp_5tuple = 2 * sizeof(__u32) + 2 * sizeof(__u16);
    size_t sum_udp_nat = 2 * sizeof(__u32) + 4 * sizeof(__u16) + sizeof(__u64);
    size_t sum_cidr = 2 * sizeof(__u32);
    size_t sum_cookie = sizeof(__u32) + 2 * sizeof(__u16);
    size_t sum_cfg = 4 * sizeof(__u32) + 6 * sizeof(__u16);
    size_t sum_stats = 9 * sizeof(__u64);
    size_t sum_ip_traf = 3 * sizeof(__u64);
    size_t sum_ip_name = sizeof(__u64);
    size_t sum_rr_hdr = 4 * sizeof(__u16) + sizeof(__u32);

    assert(sizeof(struct xdns_session_key) == sum_session_key);
    assert(sizeof(struct xdns_session_val) == sum_session_val);
    assert(sizeof(struct xdns_tcp_session_key) == sum_tcp_key);
    assert(sizeof(struct xdns_tcp_session_val) == sum_tcp_val);
    assert(sizeof(struct xdns_udp_5tuple_key) == sum_udp_5tuple);
    assert(sizeof(struct xdns_udp_nat_val) == sum_udp_nat);
    assert(sizeof(struct xdns_cidr_key) == sum_cidr);
    assert(sizeof(struct xdns_cookie_val) == sum_cookie);
    assert(sizeof(struct xdns_config) == sum_cfg);
    assert(sizeof(struct xdns_stats) == sum_stats);
    assert(sizeof(struct xdns_ip_traffic) == sum_ip_traf);
    assert(sizeof(struct xdns_ip_name) == sum_ip_name);
    assert(sizeof(struct xdns_rr_hdr) == sum_rr_hdr);

    /* Verify natural alignments <= 8 and alignment of all 8-byte fields */
    assert(_Alignof(struct xdns_session_val) == 8);
    assert(_Alignof(struct xdns_tcp_session_val) == 8);
    assert(_Alignof(struct xdns_udp_nat_val) == 8);
    assert(_Alignof(struct xdns_stats) == 8);
    assert(_Alignof(struct xdns_ip_traffic) == 8);
    assert(_Alignof(struct xdns_ip_name) == 8);
    assert(_Alignof(struct xdns_rr_hdr) == 1);

    printf("[PASS] prop_01_abi_layout_invariants (13 ABI structs verified)\n");
}

/* ---------- Property 2: xdns_parse_ipv4_fast vs inet_pton Parity ---------- */
/* Commits: 6a1e7bb */
static void prop_02_ipv4_fast_parse_parity(void)
{
    const int trials = 1000;
    for (int t = 0; t < trials; t++) {
        char buf[64];
        uint32_t kind = rng_u32() % 10U;
        if (kind < 4U) {
            /* Random valid dotted-quad including 0.0.0.0 and 255.255.255.255 */
            uint32_t a = (t == 0) ? 0U : (t == 1 ? 255U : (rng_u32() & 0xFFU));
            uint32_t b = (t == 0) ? 0U : (t == 1 ? 255U : (rng_u32() & 0xFFU));
            uint32_t c = (t == 0) ? 0U : (t == 1 ? 255U : (rng_u32() & 0xFFU));
            uint32_t d = (t == 0) ? 0U : (t == 1 ? 255U : (rng_u32() & 0xFFU));
            snprintf(buf, sizeof(buf), "%u.%u.%u.%u", a, b, c, d);
        } else if (kind == 4U) {
            /* Leading zeros */
            snprintf(buf, sizeof(buf), "0%u.%u.%u.%u",
                     rng_range(0, 9), rng_range(0, 255), rng_range(0, 255), rng_range(0, 255));
        } else if (kind == 5U) {
            /* Out-of-range octet >= 256 */
            uint32_t bad = rng_range(256, 9999);
            int pos = (int)(rng_u32() % 4U);
            uint32_t o[4] = { rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU };
            o[pos] = bad;
            snprintf(buf, sizeof(buf), "%u.%u.%u.%u", o[0], o[1], o[2], o[3]);
        } else if (kind == 6U) {
            /* Wrong number of octets / trailing dot / double dot */
            uint32_t sub = rng_u32() % 4U;
            if (sub == 0U)
                snprintf(buf, sizeof(buf), "%u.%u.%u", rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU);
            else if (sub == 1U)
                snprintf(buf, sizeof(buf), "%u.%u.%u.%u.%u",
                         rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU);
            else if (sub == 2U)
                snprintf(buf, sizeof(buf), "%u.%u.%u.", rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU);
            else
                snprintf(buf, sizeof(buf), "%u..%u.%u", rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU);
        } else if (kind == 7U) {
            /* Trailing junk or whitespace */
            snprintf(buf, sizeof(buf), "%u.%u.%u.%u%c",
                     rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU, rng_u32() & 0xFFU,
                     (rng_u32() & 1U) ? 'x' : ' ');
        } else {
            /* Arbitrary random ASCII bytes */
            uint32_t len = rng_range(0, 20);
            for (uint32_t i = 0; i < len; i++) {
                static const char pool[] = "0123456789.+-ax :\t/";
                buf[i] = pool[rng_u32() % (sizeof(pool) - 1U)];
            }
            buf[len] = '\0';
        }

        struct in_addr ref_in;
        memset(&ref_in, 0, sizeof(ref_in));
        int ref_ok = (inet_pton(AF_INET, buf, &ref_in) == 1);
        __u32 fast_be = 0xDEADBEEFU;
        int fast_ok = xdns_parse_ipv4_fast(buf, &fast_be);

        assert(fast_ok == ref_ok);
        if (ref_ok)
            assert(fast_be == ref_in.s_addr);
    }
    assert(xdns_parse_ipv4_fast(NULL, NULL) == 0);
    printf("[PASS] prop_02_ipv4_fast_parse_parity (%d randomized trials)\n", trials);
}

/* ---------- Property 3: CIDR Canonicalization, Masking, and LPM Match ---------- */
/* Commits: 1d43296, c13024f, 0d1f91f */
static void prop_03_cidr_canonicalization_and_lpm(void)
{
    const int trials = 500;
    for (int t = 0; t < trials; t++) {
        uint32_t ip_host = rng_u32();
        if (t == 0) ip_host = 0U;
        if (t == 1) ip_host = 0xFFFFFFFFU;
        int pfx = (t < 33) ? t : (int)rng_range(0, 32);

        struct in_addr in;
        in.s_addr = htonl(ip_host);
        char ip_buf[INET_ADDRSTRLEN];
        assert(inet_ntop(AF_INET, &in, ip_buf, sizeof(ip_buf)) != NULL);

        char cidr_in[64], can1[64], can2[64];
        snprintf(cidr_in, sizeof(cidr_in), "%s/%d", ip_buf, pfx);

        struct xdns_cidr_key k1, k2;
        assert(xdns_parse_cidr(cidr_in, &k1, can1, sizeof(can1)) == 0);
        assert(k1.prefixlen == (__u32)pfx);

        /* Host bits must all be zero */
        __u32 mask_be = xdns_prefix_mask_be(pfx);
        assert((k1.addr & ~mask_be) == 0U);
        assert(k1.addr == (htonl(ip_host) & mask_be));

        if (pfx == 0) {
            assert(k1.addr == 0U);
            assert(strcmp(can1, "0.0.0.0/0") == 0);
        } else if (pfx == 32) {
            assert(k1.addr == htonl(ip_host));
        }

        /* Idempotency: parsing canonical output produces identical key & string */
        assert(xdns_parse_cidr(can1, &k2, can2, sizeof(can2)) == 0);
        assert(k2.prefixlen == k1.prefixlen && k2.addr == k1.addr);
        assert(strcmp(can1, can2) == 0);

        /* LPM prefix match soundness & completeness on query IP */
        uint32_t probe_host = (rng_u32() & 1U)
            ? ((ntohl(k1.addr)) | (rng_u32() & ~ntohl(mask_be)))
            : rng_u32();
        __u32 probe_be = htonl(probe_host);
        int lpm_hit = mock_lpm_prefix_match((const unsigned char *)&k1.addr, k1.prefixlen,
                                            (const unsigned char *)&probe_be, 32, 4);
        int expected_hit = ((probe_be & mask_be) == k1.addr);
        assert(lpm_hit == expected_hit);

        /* Out-of-range prefix lengths and invalid syntax MUST fail */
        int bad_pfx = (rng_u32() & 1U) ? (int)rng_range(33, 255) : -(int)rng_range(1, 50);
        snprintf(cidr_in, sizeof(cidr_in), "%s/%d", ip_buf, bad_pfx);
        assert(xdns_parse_cidr(cidr_in, &k2, can2, sizeof(can2)) != 0);
    }

    assert(xdns_parse_cidr("1.2.3.4", &((struct xdns_cidr_key){0}), NULL, 0) != 0);
    assert(xdns_parse_cidr("1.2.3.4/", &((struct xdns_cidr_key){0}), NULL, 0) != 0);
    assert(xdns_parse_cidr("1.2.3.4/24x", &((struct xdns_cidr_key){0}), NULL, 0) != 0);
    assert(xdns_parse_cidr("/24", &((struct xdns_cidr_key){0}), NULL, 0) != 0);
    printf("[PASS] prop_03_cidr_canonicalization_and_lpm (%d randomized trials)\n", trials);
}

/* ---------- Property 4: Domain Normalization, RFC1035 & FNV-1a Hash Consistency ---------- */
/* Commits: 647c625, 425da10, dbbc59d */
static void prop_04_domain_norm_rfc1035_and_fnv1a(void)
{
    const int trials = 500;
    for (int t = 0; t < trials; t++) {
        char base[300];
        if (t == 0) {
            /* Exact 253-char boundary: 63 + 1 + 63 + 1 + 63 + 1 + 61 */
            memset(base, 'a', 63); base[63] = '.';
            memset(base + 64, 'B', 63); base[127] = '.';
            memset(base + 128, 'c', 63); base[191] = '.';
            memset(base + 192, '9', 61); base[253] = '\0';
        } else {
            gen_random_rfc1035_domain(base, sizeof(base), 1, 6, 63, 253, 0);
        }

        char expected_lower[300];
        str_tolower_ascii(base, expected_lower, sizeof(expected_lower));

        /* Wrap with random leading whitespace, *. or ., trailing ., trailing whitespace + #comment */
        char wrapped[640];
        const char *ws_pre = (rng_u32() & 1U) ? "  \t " : "";
        uint32_t pmode = rng_u32() % 3U;
        const char *pfx = (pmode == 0U) ? "" : (pmode == 1U ? "*." : ".");
        const char *dot_post = (rng_u32() & 1U) ? "." : "";
        const char *cmt_post = (rng_u32() & 1U) ? " \t # trailing comment\n" : "\n";
        snprintf(wrapped, sizeof(wrapped), "%s%s%s%s%s", ws_pre, pfx, base, dot_post, cmt_post);

        char norm[256], norm_idem[256];
        normalize_domain(wrapped, norm, sizeof(norm));
        assert(strcmp(norm, expected_lower) == 0);

        /* Idempotency */
        normalize_domain(norm, norm_idem, sizeof(norm_idem));
        assert(strcmp(norm, norm_idem) == 0);

        /* Fused normalize_domain_and_hash must match normalize_domain + xdns_hash_domain */
        __u64 h_fused = 0;
        int rc = normalize_domain_and_hash(wrapped, &h_fused);
        assert(rc == 1);
        assert(h_fused == xdns_hash_domain(norm));
        assert(h_fused == xdns_hash_domain(base)); /* xdns_hash_domain also normalizes A-Z */

        /* Mutate into invalid RFC1035 domain and verify rejection across both functions */
        char bad[400];
        uint32_t bad_kind = rng_u32() % 7U;
        if (bad_kind == 0U) {
            /* Label > 63 chars */
            uint32_t blen = rng_range(64, 90);
            memset(bad, 'a', blen);
            memcpy(bad + blen, ".com", 5);
        } else if (bad_kind == 1U) {
            /* Total > 253 chars */
            memset(bad, 'a', 63); bad[63] = '.';
            memset(bad + 64, 'b', 63); bad[127] = '.';
            memset(bad + 128, 'c', 63); bad[191] = '.';
            uint32_t last_len = rng_range(62, 63);
            memset(bad + 192, 'd', last_len);
            bad[192 + last_len] = '\0';
        } else if (bad_kind == 2U) {
            /* Leading '-' in a label */
            snprintf(bad, sizeof(bad), "-%s", base);
        } else if (bad_kind == 3U) {
            /* Trailing '-' in a label */
            snprintf(bad, sizeof(bad), "lbl-.%s", base);
        } else if (bad_kind == 4U) {
            /* Empty label '..' */
            snprintf(bad, sizeof(bad), "a..%s", base);
        } else if (bad_kind == 5U) {
            /* Illegal char outside [a-z0-9-.] */
            static const char bad_chars[] = "_/;!$@";
            char bc = bad_chars[rng_u32() % (sizeof(bad_chars) - 1U)];
            snprintf(bad, sizeof(bad), "x%cy.example.com", bc);
        } else {
            /* Two tokens on one line */
            snprintf(bad, sizeof(bad), "%s extra.org", base);
        }

        char bad_norm[256];
        normalize_domain(bad, bad_norm, sizeof(bad_norm));
        assert(bad_norm[0] == '\0');
        __u64 bad_h = 0;
        assert(normalize_domain_and_hash(bad, &bad_h) < 0);
    }
    printf("[PASS] prop_04_domain_norm_rfc1035_and_fnv1a (%d randomized trials)\n", trials);
}

/* ---------- Property 5: DNS QNAME Wire Bounds & 3-Suffix Hash Parity ---------- */
/* Commits: 7b820c4, 06ea1b6, 0d1f91f */
static void prop_05_qname_wire_bounds_and_suffix_hashes(void)
{
    const int trials = 500;
    for (int t = 0; t < trials; t++) {
        /* 1. Valid wire QNAME within 128-byte scan limit (text len <= 126 -> wire len <= 128) */
        char dom[200];
        if (t == 0) {
            /* Exact 128-byte wire QNAME boundary (text len == 126) */
            memset(dom, 'a', 60); dom[60] = '.';
            memset(dom + 61, 'b', 52); dom[113] = '.';
            memcpy(dom + 114, "xexample.com", 13);
            assert(strlen(dom) == 126);
        } else {
            gen_random_rfc1035_domain(dom, sizeof(dom), 1, 7, 63, 126, 0);
        }

        __u32 qname_off = rng_range(12, 128);
        unsigned char pkt[512];
        memset(pkt, 0, sizeof(pkt));
        size_t wlen = encode_wire_name(dom, pkt + qname_off, sizeof(pkt) - qname_off);
        assert(wlen == strlen(dom) + 2U);
        assert(wlen <= XDNS_MAX_DNS_NAME_LEN);

        __u64 h_full = 0, h_sub3 = 0, h_sub2 = 0, h_sub1 = 0;
        __u32 qtype_off = 0;
        assert(xdns_parse_qname_hashes(pkt, pkt + qname_off + wlen, qname_off,
                                       &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
        assert(qtype_off == qname_off + (__u32)wlen);
        assert(h_full == xdns_hash_domain(dom));

        /* Compute trailing dots to verify exact h_sub1, h_sub2, h_sub3 */
        const char *dots[8];
        int ndots = 0;
        for (const char *p = dom; *p; p++) {
            if (*p == '.' && ndots < 8)
                dots[ndots++] = p + 1;
        }
        __u64 exp_sub1 = (ndots >= 1) ? xdns_hash_domain(dots[ndots - 1]) : 0;
        __u64 exp_sub2 = (ndots >= 2) ? xdns_hash_domain(dots[ndots - 2]) : 0;
        __u64 exp_sub3 = (ndots >= 3) ? xdns_hash_domain(dots[ndots - 3]) : 0;
        assert(h_sub1 == exp_sub1);
        assert(h_sub2 == exp_sub2);
        assert(h_sub3 == exp_sub3);

        /* Any truncation strictly shorter than qname_off + wlen MUST return 0 */
        size_t trunc_len = qname_off + rng_range(0, (uint32_t)(wlen - 1U));
        assert(xdns_parse_qname_hashes(pkt, pkt + trunc_len, qname_off,
                                       &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

        /* 2. Malformed QNAME rejection (label > 63, pointer 0xC0, premature NUL, >128B wire) */
        unsigned char bad_pkt[512];
        memset(bad_pkt, 'a', sizeof(bad_pkt));
        uint32_t bad_type = rng_u32() % 5U;
        if (bad_type == 0U) {
            /* Label length > 63 (64..255) */
            bad_pkt[qname_off] = (unsigned char)rng_range(64, 255);
            assert(xdns_parse_qname_hashes(bad_pkt, bad_pkt + sizeof(bad_pkt), qname_off,
                                           &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);
        } else if (bad_type == 1U) {
            /* Compression pointer at start or mid-QNAME */
            bad_pkt[qname_off] = 3;
            bad_pkt[qname_off + 4] = (unsigned char)(0xC0U | rng_range(0, 63));
            bad_pkt[qname_off + 5] = 0x0C;
            assert(xdns_parse_qname_hashes(bad_pkt, bad_pkt + sizeof(bad_pkt), qname_off,
                                           &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);
        } else if (bad_type == 2U) {
            /* Premature NUL inside label */
            uint32_t llen = rng_range(2, 20);
            bad_pkt[qname_off] = (unsigned char)llen;
            bad_pkt[qname_off + 1 + rng_range(0, llen - 1U)] = 0;
            bad_pkt[qname_off + 1 + llen] = 0;
            assert(xdns_parse_qname_hashes(bad_pkt, bad_pkt + sizeof(bad_pkt), qname_off,
                                           &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);
        } else if (bad_type == 3U) {
            /* Wire length >= 129 bytes (exceeds XDNS_MAX_DNS_NAME_LEN) */
            char over128[260];
            gen_random_rfc1035_domain(over128, sizeof(over128), 3, 6, 63, 200, 1);
            if (strlen(over128) >= 127U) {
                size_t ow = encode_wire_name(over128, bad_pkt + qname_off, sizeof(bad_pkt) - qname_off);
                assert(ow >= 129U);
                assert(xdns_parse_qname_hashes(bad_pkt, bad_pkt + qname_off + ow, qname_off,
                                               &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);
            }
        } else {
            /* Root-only NUL or qname_off > 128 */
            bad_pkt[qname_off] = 0;
            assert(xdns_parse_qname_hashes(bad_pkt, bad_pkt + sizeof(bad_pkt), qname_off,
                                           &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);
            assert(xdns_parse_qname_hashes(pkt, pkt + qname_off + wlen, 129U,
                                           &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);
        }
    }
    printf("[PASS] prop_05_qname_wire_bounds_and_suffix_hashes (%d randomized trials)\n", trials);
}

/* ---------- Property 6: DNS Name Skip, Compression Loop/OOB, and Answer RR Bounds ---------- */
/* Commits: c9142ed, 3a1357c, 61d70b1, c6eb25d, 0d1f91f */
static void prop_06_dns_skip_name_and_answer_rr_bounds(void)
{
    const int trials = 500;
    for (int t = 0; t < trials; t++) {
        /* Part A: Randomized multi-RR DNS response packet parsing & arbitrary truncation */
        unsigned char pkt[1500];
        memset(pkt, 0, sizeof(pkt));
        __u32 dns_off = rng_range(34, 96);
        size_t off = dns_off + 12U;

        __u16 qdcount = (__u16)rng_range(1, 2);
        for (__u16 q = 0; q < qdcount; q++) {
            char qdom[120];
            gen_random_rfc1035_domain(qdom, sizeof(qdom), 2, 4, 20, 60, 1);
            off += encode_wire_name(qdom, pkt + off, sizeof(pkt) - off);
            pkt[off++] = 0; pkt[off++] = 1;
            pkt[off++] = 0; pkt[off++] = 1;
        }
        size_t expected_ans_start = off;

        int n_rr = (int)rng_range(1, XDNS_MAX_DNS_ANSWERS);
        __u16 exp_type[XDNS_MAX_DNS_ANSWERS];
        __u32 exp_ttl[XDNS_MAX_DNS_ANSWERS];
        __u16 exp_rdlen[XDNS_MAX_DNS_ANSWERS];
        __u32 exp_ip[XDNS_MAX_DNS_ANSWERS];

        for (int a = 0; a < n_rr; a++) {
            unsigned char nm[80];
            size_t nmlen = 0;
            uint32_t nm_kind = rng_u32() % 3U;
            if (nm_kind == 0U) {
                nm[0] = (unsigned char)(0xC0U | (rng_u32() & 0x03U));
                nm[1] = (unsigned char)(dns_off + 12U);
                nmlen = 2;
            } else if (nm_kind == 1U) {
                nmlen = encode_wire_name("a.cdn.example.org", nm, sizeof(nm));
            } else {
                nm[0] = 3; nm[1] = 'c'; nm[2] = 'd'; nm[3] = 'n';
                nm[4] = 0xC0; nm[5] = (unsigned char)(dns_off + 12U);
                nmlen = 6;
            }

            uint32_t rkind = rng_u32() % 4U;
            __u16 atype = 1, rdlen = 4;
            unsigned char rdata[255];
            memset(rdata, (int)(rng_u32() & 0xFFU), sizeof(rdata));
            __u32 ttl = rng_u32();
            __u32 ans_ip = 0;

            if (rkind == 0U) {
                atype = 1;
                rdlen = 4;
                uint32_t raw_ip = rng_u32();
                memcpy(rdata, &raw_ip, 4);
                ans_ip = raw_ip;
            } else if (rkind == 1U) {
                atype = 28; /* AAAA */
                rdlen = 16;
            } else if (rkind == 2U) {
                atype = 5; /* CNAME */
                rdlen = (__u16)rng_range(1, 32);
            } else {
                atype = (rng_u32() & 1U) ? 16 : 65; /* TXT or HTTPS */
                rdlen = (__u16)rng_range(0, (off + nmlen + 10 + 255 < 1480) ? 255 : 64);
            }

            if (off + nmlen + 10U + rdlen > 1490U) {
                n_rr = a;
                break;
            }
            exp_type[a] = atype;
            exp_ttl[a] = ttl;
            exp_rdlen[a] = rdlen;
            exp_ip[a] = ans_ip;
            off = append_rr(pkt, off, nm, nmlen, atype, 1, ttl, rdata, rdlen);
        }

        __u32 cur = 0;
        assert(xdns_dns_answers_start(pkt, pkt + off, dns_off, qdcount, &cur) == 1);
        assert(cur == (__u32)expected_ans_start);

        for (int a = 0; a < n_rr; a++) {
            __u16 got_type = 0, got_rdlen = 0;
            __u32 got_ttl = 0, got_ip = 0;
            __u32 prev_cur = cur;
            assert(xdns_next_answer_rr(pkt, pkt + off, &cur,
                                       &got_type, &got_ttl, &got_rdlen, &got_ip) == 1);
            assert(cur > prev_cur);
            assert(cur <= off);
            assert(got_type == exp_type[a]);
            assert(got_ttl == exp_ttl[a]);
            assert(got_rdlen == exp_rdlen[a]);
            assert(got_ip == exp_ip[a]);
        }
        assert(cur == off);

        /* Truncation strictly inside the last RR MUST fail safely */
        if (n_rr > 0 && expected_ans_start + 1 < off) {
            __u32 trunc_end = rng_range((uint32_t)expected_ans_start, (uint32_t)(off - 1U));
            __u32 tcur = (__u32)expected_ans_start;
            int parsed = 0;
            while (parsed < n_rr) {
                __u16 gt = 0, gr = 0;
                __u32 gttl = 0, gip = 0;
                if (!xdns_next_answer_rr(pkt, pkt + trunc_end, &tcur, &gt, &gttl, &gr, &gip))
                    break;
                assert(tcur <= trunc_end);
                parsed++;
            }
            assert(parsed < n_rr);
        }

        /* rdlen >= 256 MUST always be rejected */
        unsigned char big_pkt[600];
        memset(big_pkt, 0, sizeof(big_pkt));
        unsigned char ptr2[2] = { 0xC0, 0x0C };
        __u16 bad_rdlen = (__u16)rng_range(256, 512);
        size_t boff = append_rr(big_pkt, 20, ptr2, 2, 16, 1, 60, big_pkt, 0);
        big_pkt[20 + 2 + 8] = (unsigned char)(bad_rdlen >> 8);
        big_pkt[20 + 2 + 9] = (unsigned char)(bad_rdlen & 0xFFU);
        __u32 bcur = 20;
        __u16 bt = 0, br = 0;
        __u32 bttl = 0, bip = 0;
        assert(xdns_next_answer_rr(big_pkt, big_pkt + boff + bad_rdlen, &bcur,
                                   &bt, &bttl, &br, &bip) == 0);

        /* Part B: Adversarial fuzzing of xdns_skip_dns_name */
        unsigned char fuzz[1600];
        uint32_t flen = rng_range(0, 1550);
        for (uint32_t i = 0; i < flen; i++)
            fuzz[i] = (unsigned char)(rng_u32() & 0xFFU);

        /* Inject specific adversarial patterns on alternating trials */
        __u32 foff = (flen > 0) ? rng_range(0, (flen > 1500) ? 1500 : flen) : 0;
        if ((t % 4) == 0 && flen >= 4 && foff + 2 <= flen) {
            /* Self-loop / forward pointer 0xC0xx */
            fuzz[foff] = 0xC0;
            fuzz[foff + 1] = (unsigned char)(foff & 0xFFU);
        } else if ((t % 4) == 1 && foff + 2 <= flen) {
            /* Reserved label class 0x40..0xBF */
            fuzz[foff] = (unsigned char)rng_range(0x40, 0xBF);
        } else if ((t % 4) == 2 && flen >= 130) {
            /* Chain of >64 1-byte labels (exceeds step < 64 bound) */
            foff = 0;
            for (int k = 0; k < 70; k++) {
                fuzz[k * 2] = 1;
                fuzz[k * 2 + 1] = 'a';
            }
            fuzz[140] = 0;
        }

        __u32 io_off = foff;
        int sres = xdns_skip_dns_name(fuzz, fuzz + flen, &io_off);
        if (sres == 1) {
            assert(io_off > foff);
            assert(io_off <= flen);
            assert(io_off <= XDNS_MAX_DNS_PKT_OFF + 2U);
        } else {
            assert(sres == 0);
        }
    }
    printf("[PASS] prop_06_dns_skip_name_and_answer_rr_bounds (%d randomized trials)\n", trials);
}

/* ---------- Property 7: Type A-Only DNS Query Interception ---------- */
/* Commit: 17a3ec5 */
static void prop_07_dns_type_a_only_interception(void)
{
    init_skb_buffers();
    const int trials = 300;
    static const __u16 interesting_qtypes[] = { 1, 28, 65, 5, 15, 16, 33, 64, 255 };

    for (int t = 0; t < trials; t++) {
        mock_btf_reset();
        struct xdns_config cfg;
        seed_default_bpf_config(&cfg);

        char dom[120];
        gen_random_rfc1035_domain(dom, sizeof(dom), 1, 5, 16, 90, 1);

        /* Register either exact domain or a random 1/2/3-label suffix in xdns_domains */
        const char *dots[8];
        int ndots = 0;
        for (const char *p = dom; *p; p++) {
            if (*p == '.' && ndots < 8)
                dots[ndots++] = p + 1;
        }
        int choice = (int)rng_range(0, (uint32_t)(ndots < 3 ? ndots : 3));
        const char *reg_dom = (choice == 0) ? dom : dots[ndots - choice];
        __u64 reg_hash = xdns_hash_domain(reg_dom);
        __u8 one = 1;
        assert(bpf_map_update_elem(&xdns_domains, &reg_hash, &one, BPF_ANY) == 0);

        __u16 qtype = (t % 3 == 0)
            ? 1
            : ((t % 3 == 1)
                ? interesting_qtypes[rng_u32() % (sizeof(interesting_qtypes) / sizeof(interesting_qtypes[0]))]
                : (__u16)(rng_u32() & 0xFFFFU));

        unsigned char raw[512];
        memset(raw, 0, sizeof(raw));
        __u32 cli_ip = htonl(0xC0A80800U | rng_range(2, 250));
        __u32 dns_ip = htonl(0x08080808U);
        size_t l4_off = build_eth_ipv4(raw, (__u8)rng_range(5, 8), 0, IPPROTO_UDP, cli_ip, dns_ip, 64);
        struct udphdr *udp = (struct udphdr *)(raw + l4_off);
        udp->source = htons((__u16)rng_range(1024, 65000));
        udp->dest = htons(53);
        udp->check = htons(0x4242);
        struct dnshdr *dns = (struct dnshdr *)(raw + l4_off + sizeof(*udp));
        dns->id = htons((__u16)(rng_u32() & 0xFFFFU));
        dns->qdcount = htons(1);
        size_t qoff = l4_off + sizeof(*udp) + sizeof(*dns);
        qoff += encode_wire_name(dom, raw + qoff, sizeof(raw) - qoff);
        raw[qoff++] = (unsigned char)(qtype >> 8);
        raw[qoff++] = (unsigned char)(qtype & 0xFFU);
        raw[qoff++] = 0;
        raw[qoff++] = 1;
        udp->len = htons((__u16)(qoff - l4_off));
        ((struct iphdr *)(raw + 14))->tot_len = htons((__u16)(qoff - 14));

        struct __sk_buff skb;
        setup_mock_skb(&skb, raw, (__u32)qoff, (__u32)qoff);
        assert(process_outbound(&skb) == TC_ACT_UNSPEC);

        struct iphdr *out_ip = (struct iphdr *)(g_skb_buf_a + 14);
        struct udphdr *out_udp = (struct udphdr *)(g_skb_buf_a + l4_off);
        struct xdns_session_key sk = {
            .client_ip = cli_ip,
            .client_port = udp->source,
            .tx_id = dns->id,
        };

        if (qtype == 1) {
            assert(out_ip->daddr == cfg.xkcp_dns_ip);
            assert(out_udp->dest == cfg.xkcp_dns_port);
            assert(bpf_map_lookup_elem(&xdns_sessions, &sk) != NULL);
        } else {
            assert(out_ip->daddr == dns_ip);
            assert(out_udp->dest == htons(53));
            assert(bpf_map_lookup_elem(&xdns_sessions, &sk) == NULL);
        }
    }
    mock_btf_reset();
    printf("[PASS] prop_07_dns_type_a_only_interception (%d randomized trials)\n", trials);
}

/* ---------- Property 8: Bogon/Rebinding Guard & Static IP Protection ---------- */
/* Commits: 1d43296, d916867, 0d1f91f */
static int ref_is_unroutable(__u32 ip_be, const struct xdns_config *cfg)
{
    __u32 h = ntohl(ip_be);
    if ((h & 0xFF000000U) == 0x00000000U) return 1;
    if ((h & 0xFF000000U) == 0x7F000000U) return 1;
    if ((h & 0xFFFF0000U) == 0xA9FE0000U) return 1;
    if ((h & 0xE0000000U) == 0xE0000000U) return 1;
    if (cfg) {
        if (cfg->xkcp_dns_ip && ip_be == cfg->xkcp_dns_ip) return 1;
        if (cfg->xkcp_tcp_ip && ip_be == cfg->xkcp_tcp_ip) return 1;
        if (cfg->xkcp_udp_ip && ip_be == cfg->xkcp_udp_ip) return 1;
    }
    return 0;
}

static int ref_is_private_or_cgnat(__u32 ip_be)
{
    __u32 h = ntohl(ip_be);
    if ((h & 0xFF000000U) == 0x0A000000U) return 1;
    if ((h & 0xFFC00000U) == 0x64400000U) return 1;
    if ((h & 0xFFF00000U) == 0xAC100000U) return 1;
    if ((h & 0xFFFF0000U) == 0xC0A80000U) return 1;
    return 0;
}

static void prop_08_bogon_rebinding_and_static_protection(void)
{
    init_skb_buffers();
    const int trials = 400;
    for (int t = 0; t < trials; t++) {
        struct xdns_config cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.xkcp_dns_ip = htonl(0x7F000001U);
        cfg.xkcp_dns_port = htons(5353);
        cfg.xkcp_tcp_ip = htonl(0xC0A80801U);
        cfg.xkcp_tcp_port = htons(12345);
        cfg.xkcp_udp_ip = htonl(0x64400002U);
        cfg.xkcp_udp_port = htons(12346);
        cfg.enabled = 1;

        /* Sample diverse IP classes */
        uint32_t cls = rng_u32() % 10U;
        __u32 ip_h;
        if (cls == 0U) ip_h = rng_u32() & 0x00FFFFFFU; /* 0.0.0.0/8 */
        else if (cls == 1U) ip_h = 0x7F000000U | (rng_u32() & 0x00FFFFFFU); /* 127/8 */
        else if (cls == 2U) ip_h = 0xA9FE0000U | (rng_u32() & 0xFFFFU); /* 169.254/16 */
        else if (cls == 3U) ip_h = 0xE0000000U | (rng_u32() & 0x1FFFFFFFU); /* 224/3 */
        else if (cls == 4U) ip_h = 0x0A000000U | (rng_u32() & 0x00FFFFFFU); /* 10/8 */
        else if (cls == 5U) ip_h = 0x64400000U | (rng_u32() & 0x003FFFFFU); /* 100.64/10 */
        else if (cls == 6U) ip_h = 0xAC100000U | (rng_u32() & 0x000FFFFFU); /* 172.16/12 */
        else if (cls == 7U) ip_h = 0xC0A80000U | (rng_u32() & 0xFFFFU); /* 192.168/16 */
        else if (cls == 8U) ip_h = ntohl(cfg.xkcp_tcp_ip);
        else ip_h = rng_u32();

        __u32 ip_be = htonl(ip_h);
        int unrout = ref_is_unroutable(ip_be, &cfg);
        int priv = ref_is_private_or_cgnat(ip_be);
        assert(xdns_is_unroutable_or_self_ipv4(ip_be, &cfg) == unrout);
        assert(xdns_is_bogon_or_self_ipv4(ip_be, &cfg) == (unrout || priv));

        __u64 now = rng_u64() & 0x0FFFFFFFFFFFFFFFULL;
        __u64 expire_ts;
        uint32_t exp_kind = rng_u32() % 4U;
        if (exp_kind == 0U) expire_ts = 0xFFFFFFFFFFFFFFFFULL;
        else if (exp_kind == 1U) expire_ts = now;
        else if (exp_kind == 2U) expire_ts = (now > 0) ? (now - 1ULL) : 0ULL;
        else expire_ts = now + rng_range(1, 86400);

        int allow = xdns_allow_ip_set_entry(ip_be, expire_ts, now, &cfg);
        if (unrout || now >= expire_ts) {
            assert(allow == 0);
        } else if (expire_ts == 0xFFFFFFFFFFFFFFFFULL) {
            assert(allow == 1);
        } else {
            assert(allow == !priv);
        }

        /* Verify learn_dns_answers NEVER overwrites a permanent UINT64_MAX entry */
        if ((t % 4) == 0 && !unrout && !priv) {
            mock_btf_reset();
            __u32 k0 = 0;
            assert(bpf_map_update_elem(&xdns_config_map, &k0, &cfg, BPF_ANY) == 0);
            __u64 perm = 0xFFFFFFFFFFFFFFFFULL;
            assert(bpf_map_update_elem(&xdns_ip_set, &ip_be, &perm, BPF_ANY) == 0);

            unsigned char raw[256];
            memset(raw, 0, sizeof(raw));
            size_t l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_UDP, cfg.xkcp_dns_ip, htonl(0xC0A8080AU), 96);
            struct udphdr *udp = (struct udphdr *)(raw + l4_off);
            udp->source = cfg.xkcp_dns_port;
            udp->dest = htons(51001);
            struct dnshdr *dns = (struct dnshdr *)(raw + l4_off + sizeof(*udp));
            dns->id = htons(0x3344);
            dns->flags = htons(0x8180);
            dns->qdcount = htons(1);
            dns->ancount = htons(1);
            size_t roff = l4_off + sizeof(*udp) + sizeof(*dns);
            roff += encode_wire_name("example.com", raw + roff, sizeof(raw) - roff);
            raw[roff++] = 0; raw[roff++] = 1;
            raw[roff++] = 0; raw[roff++] = 1;
            unsigned char ptr_c00c[2] = { 0xC0, 0x0C };
            roff = append_rr(raw, roff, ptr_c00c, 2, 1, 1, 300, (const unsigned char *)&ip_be, 4);
            udp->len = htons((__u16)(roff - l4_off));
            ((struct iphdr *)(raw + 14))->tot_len = htons((__u16)(roff - 14));

            struct xdns_session_key sk = {
                .client_ip = htonl(0xC0A8080AU),
                .client_port = htons(51001),
                .tx_id = dns->id,
            };
            struct xdns_session_val sv = {
                .orig_dst_ip = htonl(0x08080808U),
                .orig_dst_port = htons(53),
                .timestamp = g_mock_ktime_ns,
                .name_hash = xdns_hash_domain("example.com"),
            };
            assert(bpf_map_update_elem(&xdns_sessions, &sk, &sv, BPF_ANY) == 0);

            struct __sk_buff skb;
            setup_mock_skb(&skb, raw, (__u32)roff, (__u32)roff);
            assert(process_inbound(&skb) == TC_ACT_UNSPEC);

            __u64 *after = bpf_map_lookup_elem(&xdns_ip_set, &ip_be);
            assert(after != NULL && *after == 0xFFFFFFFFFFFFFFFFULL);
        }

        /* Verify cmd_clear_ips strictly preserves ONLY expire_ts == UINT64_MAX */
        if ((t % 8) == 0) {
            mock_ctl_reset();
            int n_entries = (int)rng_range(10, 60);
            __u32 keys[64];
            __u64 exps[64];
            int uniq = 0;
            for (int i = 0; i < n_entries; i++) {
                __u32 k = htonl(0x0B000000U | rng_range(0, 500));
                int dup = 0;
                for (int j = 0; j < uniq; j++) {
                    if (keys[j] == k) { dup = 1; break; }
                }
                if (dup) continue;
                keys[uniq] = k;
                exps[uniq] = (rng_u32() & 1U) ? 0xFFFFFFFFFFFFFFFFULL : (1000ULL + rng_range(1, 50000));
                g_ip_map[uniq].used = 1;
                g_ip_map[uniq].key = k;
                g_ip_map[uniq].expire_ts = exps[uniq];
                uniq++;
            }
            silence_stdio_begin();
            int crc = cmd_clear_ips();
            silence_stdio_end();
            assert(crc == 0);

            for (int j = 0; j < uniq; j++) {
                int present = 0;
                for (int m = 0; m < MOCK_CAP; m++) {
                    if (g_ip_map[m].used && g_ip_map[m].key == keys[j]) {
                        present = 1;
                        assert(g_ip_map[m].expire_ts == exps[j]);
                    }
                }
                if (exps[j] == 0xFFFFFFFFFFFFFFFFULL)
                    assert(present == 1);
                else
                    assert(present == 0);
            }
        }
    }
    mock_btf_reset();
    mock_ctl_reset();
    printf("[PASS] prop_08_bogon_rebinding_and_static_protection (%d randomized trials)\n", trials);
}

/* ---------- Property 9: load-ips / load-domains / reload-domains Convergence & Idempotence ---------- */
/* Commits: 23020b9, 1d43296, dbbc59d */
static void prop_09_ctl_load_reload_convergence_idempotence(void)
{
    char tmp_dir[] = "/tmp/xdns_prop_ctl_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);
    char ip_file[PATH_MAX], dom_file[PATH_MAX];
    snprintf(ip_file, sizeof(ip_file), "%s/static_ips.txt", tmp_dir);
    snprintf(dom_file, sizeof(dom_file), "%s/proxy_domains.txt", tmp_dir);

    const int trials = 250;
    for (int t = 0; t < trials; t++) {
        mock_ctl_reset();

        /* 1. Seed random initial kernel state: static IPs, dynamic IPs, CIDRs, domains */
        int n_dyn = (int)rng_range(1, 20);
        __u32 dyn_keys[24];
        for (int i = 0; i < n_dyn; i++) {
            dyn_keys[i] = htonl(0x01010000U + (__u32)i);
            g_ip_map[i].used = 1;
            g_ip_map[i].key = dyn_keys[i];
            g_ip_map[i].expire_ts = 50000ULL + (__u64)i;
        }
        int n_init_static = (int)rng_range(1, 40);
        int ip_slot = n_dyn;
        for (int i = 0; i < n_init_static; i++) {
            __u32 k = htonl(0xC6120000U + (__u32)rng_range(0, 120));
            int dup = 0;
            for (int j = 0; j < ip_slot; j++) {
                if (g_ip_map[j].used && g_ip_map[j].key == k) { dup = 1; break; }
            }
            if (dup) continue;
            g_ip_map[ip_slot].used = 1;
            g_ip_map[ip_slot].key = k;
            g_ip_map[ip_slot].expire_ts = 0xFFFFFFFFFFFFFFFFULL;
            ip_slot++;
        }
        int n_init_cidr = (int)rng_range(1, 20);
        int cidr_slot = 0;
        for (int i = 0; i < n_init_cidr; i++) {
            __u32 addr = htonl(0xAC100000U | (rng_range(0, 60) << 8));
            int dup = 0;
            for (int j = 0; j < cidr_slot; j++) {
                if (g_cidr_map[j].used && g_cidr_map[j].key.prefixlen == 24 &&
                    g_cidr_map[j].key.addr == addr) {
                    dup = 1;
                    break;
                }
            }
            if (dup) continue;
            g_cidr_map[cidr_slot].used = 1;
            g_cidr_map[cidr_slot].key.prefixlen = 24;
            g_cidr_map[cidr_slot].key.addr = addr;
            g_cidr_map[cidr_slot].val = 1;
            cidr_slot++;
        }

        /* 2. Write randomized static_ips.txt (including 0.0.0.0, 0.0.0.0/0, duplicates, >64 entries) */
        FILE *fp = fopen(ip_file, "w");
        assert(fp != NULL);
        fprintf(fp, "# randomized trial %d\n\n", t);

        __u32 exp_ips[256];
        int n_exp_ips = 0;
        struct xdns_cidr_key exp_cidrs[128];
        int n_exp_cidrs = 0;

        /* Include 0.0.0.0 and 0.0.0.0/0 on every 3rd trial */
        if ((t % 3) == 0) {
            fprintf(fp, "0.0.0.0\n0.0.0.0\n");
            exp_ips[n_exp_ips++] = 0U;
            fprintf(fp, "0.0.0.%u/0\n0.0.0.0/0\n", rng_range(1, 254));
            exp_cidrs[n_exp_cidrs].prefixlen = 0;
            exp_cidrs[n_exp_cidrs].addr = 0U;
            n_exp_cidrs++;
        }

        int n_file_ips = (int)rng_range(70, 140);
        for (int i = 0; i < n_file_ips; i++) {
            __u32 k = htonl(0xC6120000U | rng_range(1, 200));
            struct in_addr in = { .s_addr = k };
            char ip_s[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &in, ip_s, sizeof(ip_s));
            fprintf(fp, "%s%s\n", ip_s, (rng_u32() & 1U) ? " # cmt" : "");
            if ((i % 7) == 0)
                fprintf(fp, "  %s\n", ip_s); /* duplicate */
            int seen = 0;
            for (int j = 0; j < n_exp_ips; j++) {
                if (exp_ips[j] == k) { seen = 1; break; }
            }
            if (!seen && n_exp_ips < 256)
                exp_ips[n_exp_ips++] = k;
        }
        /* Inject invalid IP lines that must be ignored without aborting */
        fprintf(fp, "01.2.3.4\n999.1.1.1\nbad_ip\n1.2.3.4/33\n");

        int n_file_cidrs = (int)rng_range(20, 80);
        for (int i = 0; i < n_file_cidrs; i++) {
            int pfx = (int)rng_range(8, 32);
            __u32 raw_h = 0xAC100000U | rng_range(1, 65000);
            struct in_addr in = { .s_addr = htonl(raw_h) };
            char ip_s[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &in, ip_s, sizeof(ip_s));
            char line[64];
            snprintf(line, sizeof(line), "%s/%d", ip_s, pfx);
            struct xdns_cidr_key ck;
            assert(xdns_parse_cidr(line, &ck, NULL, 0) == 0);
            fprintf(fp, "%s\n", line);
            int seen = 0;
            for (int j = 0; j < n_exp_cidrs; j++) {
                if (exp_cidrs[j].prefixlen == ck.prefixlen && exp_cidrs[j].addr == ck.addr) {
                    seen = 1;
                    break;
                }
            }
            if (!seen && n_exp_cidrs < 128)
                exp_cidrs[n_exp_cidrs++] = ck;
        }
        fclose(fp);

        silence_stdio_begin();
        assert(cmd_load_ips(ip_file) == 0);
        silence_stdio_end();

        /* Verify exact static IP convergence + dynamic IP preservation */
        int actual_static_ips = 0, actual_dyn_ips = 0;
        for (int i = 0; i < MOCK_CAP; i++) {
            if (!g_ip_map[i].used) continue;
            if (g_ip_map[i].expire_ts == 0xFFFFFFFFFFFFFFFFULL) {
                actual_static_ips++;
                int found = 0;
                for (int j = 0; j < n_exp_ips; j++) {
                    if (exp_ips[j] == g_ip_map[i].key) { found = 1; break; }
                }
                assert(found);
            } else {
                actual_dyn_ips++;
            }
        }
        assert(actual_static_ips == n_exp_ips);
        assert(actual_dyn_ips == n_dyn);

        int actual_cidrs = 0;
        for (int i = 0; i < MOCK_CAP; i++) {
            if (!g_cidr_map[i].used) continue;
            actual_cidrs++;
            int found = 0;
            for (int j = 0; j < n_exp_cidrs; j++) {
                if (exp_cidrs[j].prefixlen == g_cidr_map[i].key.prefixlen &&
                    exp_cidrs[j].addr == g_cidr_map[i].key.addr) {
                    found = 1;
                    break;
                }
            }
            assert(found);
        }
        assert(actual_cidrs == n_exp_cidrs);

        /* Idempotence: second cmd_load_ips produces identical counts */
        silence_stdio_begin();
        assert(cmd_load_ips(ip_file) == 0);
        silence_stdio_end();
        int static_after = 0, cidrs_after = 0;
        for (int i = 0; i < MOCK_CAP; i++) {
            if (g_ip_map[i].used && g_ip_map[i].expire_ts == 0xFFFFFFFFFFFFFFFFULL) static_after++;
            if (g_cidr_map[i].used) cidrs_after++;
        }
        assert(static_after == n_exp_ips && cidrs_after == n_exp_cidrs);

        /* 3. Seed random initial domains & run cmd_reload_domains + idempotence check */
        int n_init_dom = (int)rng_range(10, 80);
        __u64 init_doms[80];
        for (int i = 0; i < n_init_dom; i++) {
            char dname[64];
            snprintf(dname, sizeof(dname), "dom-%03d.example.com", (int)rng_range(0, 120));
            __u64 h = xdns_hash_domain(dname);
            int dup = 0;
            for (int j = 0; j < i; j++) {
                if (init_doms[j] == h) { dup = 1; break; }
            }
            if (!dup) {
                init_doms[i] = h;
                g_dom_map[i].used = 1;
                g_dom_map[i].key = h;
                g_dom_map[i].val = 1;
            } else {
                init_doms[i] = 0;
            }
        }
        int init_active = mock_active_domains_count();

        fp = fopen(dom_file, "w");
        assert(fp != NULL);
        fprintf(fp, "# domains trial %d\nbad_underscore.com\n-bad.org\n", t);
        __u64 exp_doms[256];
        int n_exp_doms = 0;
        int n_file_doms = (int)rng_range(70, 160);
        for (int i = 0; i < n_file_doms; i++) {
            char dname[64];
            snprintf(dname, sizeof(dname), "dom-%03d.example.com", (int)rng_range(0, 180));
            __u64 h = xdns_hash_domain(dname);
            if ((rng_u32() & 1U))
                fprintf(fp, "*.%s.\n", dname);
            else
                fprintf(fp, "  %s # cmt\n", dname);
            int seen = 0;
            for (int j = 0; j < n_exp_doms; j++) {
                if (exp_doms[j] == h) { seen = 1; break; }
            }
            if (!seen && n_exp_doms < 256)
                exp_doms[n_exp_doms++] = h;
        }
        fclose(fp);

        /* Compute retained keys & expected deletions */
        g_tracked_retained_count = 0;
        int expected_stale = 0;
        for (int i = 0; i < MOCK_CAP; i++) {
            if (!g_dom_map[i].used) continue;
            int in_desired = 0;
            for (int j = 0; j < n_exp_doms; j++) {
                if (exp_doms[j] == g_dom_map[i].key) { in_desired = 1; break; }
            }
            if (in_desired)
                g_tracked_retained_keys[g_tracked_retained_count++] = g_dom_map[i].key;
            else
                expected_stale++;
        }

        g_dom_delete_calls = 0;
        g_min_active_domains_seen = init_active;
        g_track_domain_churn = 1;
        g_retained_key_dropped = 0;

        silence_stdio_begin();
        assert(cmd_reload_domains(dom_file) == 0);
        silence_stdio_end();

        /* Zero-downtime invariant: retained domains NEVER dropped, active count NEVER dropped below min(init_active, n_exp_doms) */
        assert(g_retained_key_dropped == 0);
        assert(g_min_active_domains_seen >= init_active || g_min_active_domains_seen >= n_exp_doms);
        assert(g_dom_delete_calls == expected_stale);
        assert(mock_active_domains_count() == n_exp_doms);

        /* Verify exact set match */
        for (int j = 0; j < n_exp_doms; j++) {
            int found = 0;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_dom_map[i].used && g_dom_map[i].key == exp_doms[j]) {
                    found = 1;
                    break;
                }
            }
            assert(found);
        }

        /* Idempotence: second reload-domains deletes 0 keys */
        g_dom_delete_calls = 0;
        silence_stdio_begin();
        assert(cmd_reload_domains(dom_file) == 0);
        silence_stdio_end();
        assert(g_dom_delete_calls == 0);
        assert(mock_active_domains_count() == n_exp_doms);

        /* Verify cmd_load_domains additive idempotence */
        silence_stdio_begin();
        assert(cmd_load_domains(dom_file) == 0);
        silence_stdio_end();
        assert(mock_active_domains_count() == n_exp_doms);
    }

    /* Also verify xdns_grow_array OOM cap invariance & xdns_parse_cpu_possible over 200 trials */
    for (int t = 0; t < 200; t++) {
        size_t cap = rng_range(1, 64);
        __u32 *arr = malloc(cap * sizeof(__u32));
        assert(arr != NULL);
        g_fail_realloc = 1;
        size_t saved_cap = cap;
        assert(xdns_grow_array((void **)&arr, &cap, sizeof(__u32)) == -1);
        assert(cap == saved_cap);
        g_fail_realloc = 0;
        assert(xdns_grow_array((void **)&arr, &cap, sizeof(__u32)) == 0);
        assert(cap == saved_cap * 2U);
        free(arr);

        uint32_t a_lo = rng_range(0, 15);
        uint32_t a_hi = a_lo + rng_range(0, 15);
        uint32_t b_lo = a_hi + rng_range(1, 10);
        uint32_t b_hi = b_lo + rng_range(0, 15);
        char cpulist[64];
        snprintf(cpulist, sizeof(cpulist), "%u-%u,%u-%u\n", a_lo, a_hi, b_lo, b_hi);
        long exp_cpus = (long)((a_hi - a_lo + 1U) + (b_hi - b_lo + 1U));
        assert(xdns_parse_cpu_possible(cpulist) == exp_cpus);
    }

    unlink(ip_file);
    unlink(dom_file);
    rmdir(tmp_dir);
    mock_ctl_reset();
    printf("[PASS] prop_09_ctl_load_reload_convergence_idempotence (%d randomized trials)\n", trials);
}

/* ---------- Property 10: TC_ACT_UNSPEC, IPv4/Frag, Protocol Branch, and Checksum Contract ---------- */
/* Commits: 7b820c4, ac93bab, c48c402, 0d1f91f, c359182, dbbc59d */
static void prop_10_tc_act_unspec_protocol_and_csum(void)
{
    init_skb_buffers();
    const int trials = 300;
    for (int t = 0; t < trials; t++) {
        mock_btf_reset();
        struct xdns_config cfg;
        seed_default_bpf_config(&cfg);
        if ((t % 10) == 0)
            cfg.enabled = 0;
        __u32 k0 = 0;
        assert(bpf_map_update_elem(&xdns_config_map, &k0, &cfg, BPF_ANY) == 0);

        __u64 gh_hash = xdns_hash_domain("example.com");
        __u8 one = 1;
        assert(bpf_map_update_elem(&xdns_domains, &gh_hash, &one, BPF_ANY) == 0);

        /* 1. IPv4 header validation: ihl < 5 or fragmented (MF=1 or offset!=0) MUST reject */
        unsigned char raw[512];
        __u8 ihl = (__u8)rng_range(3, 8);
        __u16 frag_vals[] = { 0, htons(0x4000), htons(0x2000), htons(0x0008), htons(0x2010) };
        __u16 frag = frag_vals[rng_u32() % 5U];
        size_t l4_off = build_eth_ipv4(raw, ihl, frag, IPPROTO_UDP,
                                       htonl(0xC0A8080AU), htonl(0x08080808U), 48);
        struct iphdr *parsed = parse_ipv4_unfragmented(raw, raw + l4_off + 8);
        if (ihl < 5 || (ntohs(frag) & 0x3FFFU) != 0U)
            assert(parsed == NULL);
        else
            assert(parsed != NULL);

        /* 2. Outbound UDP:53 DNS query with randomized ihl, udp->check (0 vs non-zero), linear vs non-linear */
        memset(raw, 0, sizeof(raw));
        __u8 good_ihl = (__u8)rng_range(5, 8);
        l4_off = build_eth_ipv4(raw, good_ihl, htons(0x4000), IPPROTO_UDP,
                                htonl(0xC0A8080AU), htonl(0x08080808U), 64);
        struct udphdr *udp = (struct udphdr *)(raw + l4_off);
        udp->source = htons((__u16)rng_range(1024, 65000));
        udp->dest = htons(53);
        int zero_csum = (rng_u32() & 1U) ? 1 : 0;
        udp->check = zero_csum ? 0 : htons((__u16)rng_range(1, 0xFFFE));
        struct dnshdr *dns = (struct dnshdr *)(raw + l4_off + sizeof(*udp));
        dns->id = htons((__u16)(rng_u32() & 0xFFFFU));
        dns->qdcount = htons(1);
        size_t qoff = l4_off + sizeof(*udp) + sizeof(*dns);
        qoff += encode_wire_name("sub.example.com", raw + qoff, sizeof(raw) - qoff);
        raw[qoff++] = 0; raw[qoff++] = 1;
        raw[qoff++] = 0; raw[qoff++] = 1;
        udp->len = htons((__u16)(qoff - l4_off));
        ((struct iphdr *)(raw + 14))->tot_len = htons((__u16)(qoff - 14));

        __u32 lin = (rng_u32() & 1U) ? (__u32)qoff : (__u32)l4_off;
        g_l3_csum_count = 0;
        g_l4_csum_count = 0;
        struct __sk_buff skb;
        setup_mock_skb(&skb, raw, (__u32)qoff, lin);
        int rc_out = process_outbound(&skb);
        assert(rc_out == TC_ACT_UNSPEC);

        if (cfg.enabled) {
            assert(g_l3_csum_count == 1);
            if (zero_csum) {
                assert(g_l4_csum_count == 0);
            } else {
                assert(g_l4_csum_count == 2);
                for (int c = 0; c < g_l4_csum_count; c++)
                    assert((g_l4_csum_calls[c].flags & BPF_F_MARK_MANGLED_0) != 0);
            }
        }

        /* 3. TC entrypoints (tc_xdns_ingress / tc_xdns_egress) MUST ALWAYS return TC_ACT_UNSPEC */
        setup_mock_skb(&skb, raw, (__u32)qoff, (__u32)qoff);
        assert(tc_xdns_ingress(&skb) == TC_ACT_UNSPEC);
        setup_mock_skb(&skb, raw, (__u32)qoff, (__u32)qoff);
        assert(tc_xdns_egress(&skb) == TC_ACT_UNSPEC);

        /* 4. Protocol branch independence: inbound TCP reverse-SNAT works without UDP dependency */
        if (cfg.enabled) {
            __u32 orig_ip = htonl(0x01010101U);
            __u16 orig_port = htons(443);
            __u16 cli_port = htons((__u16)rng_range(1024, 65000));
            struct xdns_tcp_session_key tk = {
                .client_ip = htonl(0xC0A8080AU),
                .client_port = cli_port,
                .pad = 0,
            };
            struct xdns_tcp_session_val tv = {
                .orig_dst_ip = orig_ip,
                .orig_dst_port = orig_port,
                .timestamp = g_mock_ktime_ns,
            };
            assert(bpf_map_update_elem(&xdns_tcp_sessions, &tk, &tv, BPF_ANY) == 0);

            memset(raw, 0, sizeof(raw));
            size_t t_off = build_eth_ipv4(raw, 5, 0, IPPROTO_TCP,
                                          cfg.xkcp_tcp_ip, htonl(0xC0A8080AU), sizeof(struct tcphdr));
            struct tcphdr *itcp = (struct tcphdr *)(raw + t_off);
            itcp->source = cfg.xkcp_tcp_port;
            itcp->dest = cli_port;
            itcp->doff = 5;
            itcp->ack = 1;
            setup_mock_skb(&skb, raw, (__u32)(t_off + sizeof(*itcp)), (__u32)(t_off + sizeof(*itcp)));
            assert(process_inbound(&skb) == TC_ACT_UNSPEC);
            struct iphdr *in_ip = (struct iphdr *)(g_skb_buf_a + 14);
            struct tcphdr *out_tcp = (struct tcphdr *)(g_skb_buf_a + t_off);
            assert(in_ip->saddr == orig_ip);
            assert(out_tcp->source == orig_port);
        }
    }
    mock_btf_reset();
    printf("[PASS] prop_10_tc_act_unspec_protocol_and_csum (%d randomized trials)\n", trials);
}

/* ---------- Property 11: DNS Spoof Rejection & UDP 5-Tuple NAT Invariants ---------- */
/* Commits: c13024f, 0d1f91f, c359182 */
static void prop_11_dns_spoof_and_udp_nat_invariants(void)
{
    init_skb_buffers();
    const int trials = 250;
    for (int t = 0; t < trials; t++) {
        mock_btf_reset();
        struct xdns_config cfg;
        seed_default_bpf_config(&cfg);

        /* 1. Spoofed / unsolicited inbound DNS reply MUST NEVER pollute xdns_ip_set */
        unsigned char raw[256];
        memset(raw, 0, sizeof(raw));
        __u32 spoof_ip = htonl(0xC6336400U | rng_range(1, 250));
        int bad_saddr = (t % 3 == 0);
        int bad_sport = (t % 3 == 1);
        __u32 pkt_saddr = bad_saddr ? htonl(0xC0A80899U) : cfg.xkcp_dns_ip;
        __u16 pkt_sport = bad_sport ? htons(5354) : cfg.xkcp_dns_port;

        size_t l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_UDP, pkt_saddr, htonl(0xC0A8080AU), 96);
        struct udphdr *udp = (struct udphdr *)(raw + l4_off);
        udp->source = pkt_sport;
        udp->dest = htons((__u16)rng_range(10000, 60000));
        struct dnshdr *dns = (struct dnshdr *)(raw + l4_off + sizeof(*udp));
        dns->id = htons((__u16)rng_range(1, 65534));
        dns->flags = htons(0x8180);
        dns->qdcount = htons(1);
        dns->ancount = htons(1);
        size_t roff = l4_off + sizeof(*udp) + sizeof(*dns);
        roff += encode_wire_name("spoof.example.com", raw + roff, sizeof(raw) - roff);
        raw[roff++] = 0; raw[roff++] = 1;
        raw[roff++] = 0; raw[roff++] = 1;
        unsigned char ptr2[2] = { 0xC0, 0x0C };
        roff = append_rr(raw, roff, ptr2, 2, 1, 1, 300, (const unsigned char *)&spoof_ip, 4);
        udp->len = htons((__u16)(roff - l4_off));
        ((struct iphdr *)(raw + 14))->tot_len = htons((__u16)(roff - 14));

        struct __sk_buff skb;
        setup_mock_skb(&skb, raw, (__u32)roff, (__u32)roff);
        assert(process_inbound(&skb) == TC_ACT_UNSPEC);
        assert(bpf_map_lookup_elem(&xdns_ip_set, &spoof_ip) == NULL);

        /* 2. UDP 5-tuple NAT outbound -> inbound round-trip & port range [20000..59999] */
        __u32 dst_ip = htonl(0x08080000U | rng_range(1, 250));
        __u64 perm = 0xFFFFFFFFFFFFFFFFULL;
        assert(bpf_map_update_elem(&xdns_ip_set, &dst_ip, &perm, BPF_ANY) == 0);

        __u32 k0 = 0, seq_init = rng_u32();
        assert(bpf_map_update_elem(&xdns_udp_port_seq, &k0, &seq_init, BPF_ANY) == 0);

        __u32 cli_ip = htonl(0xC0A80800U | rng_range(10, 200));
        __u16 cli_port = htons((__u16)rng_range(1024, 65000));
        __u16 dst_port = htons((__u16)rng_range(54, 65000));

        memset(raw, 0, sizeof(raw));
        l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_UDP, cli_ip, dst_ip, sizeof(struct udphdr) + 8);
        udp = (struct udphdr *)(raw + l4_off);
        udp->source = cli_port;
        udp->dest = dst_port;
        udp->len = htons(sizeof(struct udphdr) + 8);
        udp->check = (rng_u32() & 1U) ? 0 : htons(0x5555);
        g_mock_ktime_ns = 10000000000ULL + (__u64)t * 1000000ULL;

        setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*udp) + 8), (__u32)(l4_off + sizeof(*udp) + 8));
        assert(process_outbound(&skb) == TC_ACT_UNSPEC);

        struct iphdr *out_ip = (struct iphdr *)(g_skb_buf_a + 14);
        struct udphdr *out_udp = (struct udphdr *)(g_skb_buf_a + l4_off);
        assert(out_ip->daddr == cfg.xkcp_udp_ip);
        assert(out_udp->dest == cfg.xkcp_udp_port);
        __u16 mport_host = ntohs(out_udp->source);
        assert(mport_host >= 20000U && mport_host <= 59999U);
        __u16 mport_be = out_udp->source;

        /* Inbound reply reverses NAT back to exact original (dst_ip, dst_port, cli_port) */
        memset(raw, 0, sizeof(raw));
        l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_UDP, cfg.xkcp_udp_ip, cli_ip, sizeof(struct udphdr) + 8);
        udp = (struct udphdr *)(raw + l4_off);
        udp->source = cfg.xkcp_udp_port;
        udp->dest = mport_be;
        udp->len = htons(sizeof(struct udphdr) + 8);
        udp->check = htons(0x6666);

        setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*udp) + 8), (__u32)(l4_off + sizeof(*udp) + 8));
        assert(process_inbound(&skb) == TC_ACT_UNSPEC);
        out_ip = (struct iphdr *)(g_skb_buf_a + 14);
        out_udp = (struct udphdr *)(g_skb_buf_a + l4_off);
        assert(out_ip->saddr == dst_ip);
        assert(out_udp->source == dst_port);
        assert(out_udp->dest == cli_port);
    }
    mock_btf_reset();
    printf("[PASS] prop_11_dns_spoof_and_udp_nat_invariants (%d randomized trials)\n", trials);
}

/* ---------- Property 12: TCP Session Rate Monotonicity & Host Connect4/SO_ORIGINAL_DST ---------- */
/* Commits: d23dea6, 4e46737, 030f67f, c359182 */
static void prop_12_tcp_session_rate_and_connect4_invariants(void)
{
    init_skb_buffers();
    const int trials = 300;
    for (int t = 0; t < trials; t++) {
        /* 1. account_session SMP slot monotonicity & exact 4s rate calculation */
        struct xdns_tcp_session_val sv;
        memset(&sv, 0, sizeof(sv));
        __u32 init_slot = rng_range(5, 1000);
        sv.est_slot = init_slot;
        sv.cur_s_bytes = rng_range(0, 1000000);
        sv.prev_s_bytes = rng_range(0, 1000000);
        sv.bytes = sv.cur_s_bytes + sv.prev_s_bytes;
        sv.packets = 2;

        __u64 total_bytes = sv.bytes;
        __u64 total_pkts = sv.packets;
        __u32 max_slot = sv.est_slot;

        for (int step = 0; step < 8; step++) {
            __u32 pkt_bytes = rng_range(40, 1500);
            int delta_slot = (int)rng_range(0, 4) - 1; /* includes -1 out-of-order! */
            __u32 pkt_slot = (__u32)((int)max_slot + delta_slot);
            __u64 now_ns = ((__u64)pkt_slot * 4ULL + rng_range(0, 3)) * 1000000000ULL;

            __u32 prev_cur = sv.cur_s_bytes;
            __u32 prev_prev = sv.prev_s_bytes;
            account_session(&sv, pkt_bytes, now_ns);
            total_bytes += pkt_bytes;
            total_pkts += 1ULL;

            assert(sv.bytes == total_bytes);
            assert(sv.packets == total_pkts);
            assert(sv.est_slot >= max_slot); /* MUST NEVER regress */

            if (pkt_slot < max_slot) {
                assert(sv.est_slot == max_slot);
                assert(sv.cur_s_bytes == prev_cur);
                assert(sv.prev_s_bytes == prev_prev);
            } else if (pkt_slot == max_slot + 1U) {
                assert(sv.prev_s_bytes == prev_cur);
                assert(sv.cur_s_bytes == pkt_bytes);
            } else if (pkt_slot > max_slot + 1U) {
                assert(sv.prev_s_bytes == 0U);
                assert(sv.cur_s_bytes == pkt_bytes);
            }
            max_slot = sv.est_slot;
        }

        /* Verify session_rate_bps against exact formula for current slot */
        unsigned int query_sec = sv.est_slot * 4U + rng_range(0, 3);
        unsigned int elapsed = query_sec % 4U;
        unsigned int remain = 4U - elapsed;
        unsigned int expected_bps = (unsigned int)((((unsigned long long)sv.prev_s_bytes * remain +
                                                     (unsigned long long)sv.cur_s_bytes * elapsed) * 8ULL) / 16ULL);
        assert(session_rate_bps(&sv, query_sec) == expected_bps);

        /* 2. Host mode xdns_connect4 -> xdns_sockops -> xdns_getsockopt(SO_ORIGINAL_DST) */
        mock_btf_reset();
        struct xdns_config cfg;
        seed_default_bpf_config(&cfg);

        int pfx = (int)rng_range(8, 24);
        __u32 net_h = 0x0B000000U | rng_range(0, 0x00FFFFFFU);
        __u32 mask_be = xdns_prefix_mask_be(pfx);
        struct xdns_cidr_key ck = {
            .prefixlen = (__u32)pfx,
            .addr = htonl(net_h) & mask_be,
        };
        __u8 one = 1;
        assert(bpf_map_update_elem(&xdns_cidr_set, &ck, &one, BPF_ANY) == 0);

        __u32 target_ip = ck.addr | (htonl(rng_u32()) & ~mask_be);
        if (xdns_is_unroutable_or_self_ipv4(target_ip, &cfg))
            continue;
        __u16 target_port = htons((__u16)rng_range(1, 65534));
        __u16 cli_port_host = (__u16)rng_range(1024, 65000);

        struct bpf_sock_addr sa;
        memset(&sa, 0, sizeof(sa));
        sa.protocol = IPPROTO_TCP;
        sa.user_ip4 = target_ip;
        sa.user_port = target_port;
        g_mock_socket_cookie = 0x100000000ULL + (__u64)t;
        assert(xdns_connect4(&sa) == 1);
        assert(sa.user_ip4 == cfg.xkcp_tcp_ip);
        assert(sa.user_port == cfg.xkcp_tcp_port);

        struct bpf_sock_ops skops;
        memset(&skops, 0, sizeof(skops));
        skops.op = BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB;
        skops.local_ip4 = htonl(0x7F000001U);
        skops.local_port = cli_port_host;
        assert(xdns_sockops(&skops) == 1);

        struct bpf_sock sk;
        memset(&sk, 0, sizeof(sk));
        sk.dst_ip4 = htonl(0x7F000001U);
        sk.dst_port = cli_port_host;
        struct sockaddr_in orig_dst;
        memset(&orig_dst, 0, sizeof(orig_dst));
        struct bpf_sockopt sopt;
        memset(&sopt, 0, sizeof(sopt));
        sopt.sk = &sk;
        sopt.level = SOL_IP;
        sopt.optname = SO_ORIGINAL_DST;
        sopt.optval = &orig_dst;
        sopt.optval_end = (&orig_dst) + 1;
        sopt.retval = -1;
        assert(xdns_getsockopt(&sopt) == 1);
        assert(sopt.retval == 0);
        assert(orig_dst.sin_family == AF_INET);
        assert(orig_dst.sin_addr.s_addr == target_ip);
        assert(orig_dst.sin_port == target_port);
    }
    mock_btf_reset();
    printf("[PASS] prop_12_tcp_session_rate_and_connect4_invariants (%d randomized trials)\n", trials);
}

/* ---------- Property 13: cmd_add_ip TTL Saturation & session_rate_bps Saturation ---------- */
/* Invariants: INV-XDNS-08, INV-XDNS-09 */
static void prop_13_ttl_saturation_and_rate_saturation(void)
{
    const int trials = 500;
    const __u64 max_dyn = UINT64_MAX - 1ULL;

    /* 1. xdns_calc_expire_ts overflow & permanent-sentinel safety */
    const __u64 edge_nows[] = {
        0ULL,
        1ULL,
        1000000000ULL,
        1000000000000000ULL,
        UINT64_MAX - 10000000000ULL,
        UINT64_MAX - 1000000000ULL,
        UINT64_MAX - 2ULL,
        UINT64_MAX - 1ULL,
        UINT64_MAX,
    };
    const long edge_ttls[] = {
        -100L, -1L, 0L, 1L, 60L, 3600L, 86400L,
        1000000000L, 18446744073L, LONG_MAX / 2, LONG_MAX,
    };

    for (size_t i = 0; i < sizeof(edge_nows) / sizeof(edge_nows[0]); i++) {
        __u64 now_ns = edge_nows[i];
        __u64 prev_exp = 0;
        for (size_t j = 0; j < sizeof(edge_ttls) / sizeof(edge_ttls[0]); j++) {
            long ttl = edge_ttls[j];
            __u64 exp = xdns_calc_expire_ts(now_ns, ttl);
            if (ttl <= 0) {
                assert(exp == UINT64_MAX);
            } else {
                assert(exp != UINT64_MAX);
                assert(exp <= max_dyn);
                if (now_ns < max_dyn)
                    assert(exp > now_ns);
                if (prev_exp != 0)
                    assert(exp >= prev_exp);
                prev_exp = exp;
            }
        }
    }

    for (int t = 0; t < trials; t++) {
        __u64 now_ns = (t & 1) ? rng_u64() : (rng_u64() % 1000000000000000ULL);
        long ttl1 = (long)(1ULL + (rng_u64() % (uint64_t)LONG_MAX));
        long ttl2 = (long)(1ULL + (rng_u64() % (uint64_t)LONG_MAX));
        if (ttl1 > ttl2) {
            long tmp = ttl1;
            ttl1 = ttl2;
            ttl2 = tmp;
        }
        __u64 e1 = xdns_calc_expire_ts(now_ns, ttl1);
        __u64 e2 = xdns_calc_expire_ts(now_ns, ttl2);
        assert(e1 != UINT64_MAX && e2 != UINT64_MAX);
        assert(e1 <= max_dyn && e2 <= max_dyn);
        assert(e1 <= e2);
        if (now_ns < max_dyn) {
            assert(e1 > now_ns && e2 > now_ns);
            if ((__u64)ttl1 < (max_dyn - now_ns) / 1000000000ULL)
                assert(e1 == now_ns + (__u64)ttl1 * 1000000000ULL);
            else
                assert(e1 == max_dyn);
        }
    }

    /* End-to-end cmd_add_ip with LONG_MAX TTL must saturate to UINT64_MAX-1 and not persist */
    mock_ctl_reset();
    char tmp_ips[] = "/tmp/xdns_prop_ttl_XXXXXX";
    int fd = mkstemp(tmp_ips);
    assert(fd >= 0);
    close(fd);
    unlink(tmp_ips);

    char huge_ttl[32];
    snprintf(huge_ttl, sizeof(huge_ttl), "%ld", LONG_MAX);
    silence_stdio_begin();
    int rc_huge = cmd_add_ip("8.8.8.8", huge_ttl, tmp_ips);
    int rc_norm = cmd_add_ip("8.8.4.4", "3600", tmp_ips);
    int rc_perm = cmd_add_ip("1.1.1.1", "0", tmp_ips);
    silence_stdio_end();
    assert(rc_huge == 0 && rc_norm == 0 && rc_perm == 0);

    int saw_huge = 0, saw_norm = 0, saw_perm = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_ip_map[i].used)
            continue;
        if (g_ip_map[i].key == htonl(0x08080808U)) {
            assert(g_ip_map[i].expire_ts == max_dyn);
            saw_huge = 1;
        } else if (g_ip_map[i].key == htonl(0x08080404U)) {
            assert(g_ip_map[i].expire_ts > 0 && g_ip_map[i].expire_ts < max_dyn);
            saw_norm = 1;
        } else if (g_ip_map[i].key == htonl(0x01010101U)) {
            assert(g_ip_map[i].expire_ts == UINT64_MAX);
            saw_perm = 1;
        }
    }
    assert(saw_huge && saw_norm && saw_perm);
    unlink(tmp_ips);

    /* 2. session_rate_bps saturation at >= 4.29 Gbps (no mod-2^32 truncation) */
    for (int t = 0; t < trials; t++) {
        struct xdns_tcp_session_val sv;
        memset(&sv, 0, sizeof(sv));
        unsigned int base_slot = rng_range(10, 1000000);
        sv.est_slot = base_slot;

        if (t < 8) {
            /* Explicit boundary cases at and above 4.29 Gbps (2^31 bytes per 4s slot) */
            static const __u32 edge_bytes[] = {
                0U, 0x7FFFFFFFU, 0x80000000U, 0x80000001U,
                0xC0000000U, 0xFFFFFFFEU, 0xFFFFFFFFU, 0xA0000000U
            };
            sv.prev_s_bytes = edge_bytes[t];
            sv.cur_s_bytes = edge_bytes[(t + 3) & 7];
        } else {
            sv.prev_s_bytes = (t & 1) ? (0x80000000U | rng_u32()) : rng_u32();
            sv.cur_s_bytes = (t & 2) ? (0x80000000U | rng_u32()) : rng_u32();
        }

        for (unsigned int slot_delta = 0; slot_delta <= 3; slot_delta++) {
            for (unsigned int el = 0; el < 4; el++) {
                unsigned int query_sec = (base_slot + slot_delta) * 4U + el;
                unsigned long long exp_prev = 0, exp_cur = 0;
                unsigned int exp_el = el, exp_rem = 4U - el;
                unsigned int expected = 0;
                if (slot_delta == 0) {
                    exp_prev = sv.prev_s_bytes;
                    exp_cur = sv.cur_s_bytes;
                    unsigned long long raw = (exp_prev * exp_rem + exp_cur * exp_el) * 8ULL / 16ULL;
                    expected = (raw > UINT_MAX) ? UINT_MAX : (unsigned int)raw;
                } else if (slot_delta == 1) {
                    exp_prev = sv.cur_s_bytes;
                    unsigned long long raw = (exp_prev * 4ULL) * 8ULL / 16ULL;
                    expected = (raw > UINT_MAX) ? UINT_MAX : (unsigned int)raw;
                } else if (slot_delta == 2 && el < 2) {
                    exp_prev = sv.cur_s_bytes / 2U;
                    unsigned long long raw = (exp_prev * 4ULL) * 8ULL / 16ULL;
                    expected = (raw > UINT_MAX) ? UINT_MAX : (unsigned int)raw;
                } else {
                    expected = 0;
                }
                unsigned int got = session_rate_bps(&sv, query_sec);
                assert(got == expected);
            }
        }
    }

    /* Direct saturation check: max 32-bit bytes in both slots MUST saturate to UINT_MAX */
    struct xdns_tcp_session_val max_sv;
    memset(&max_sv, 0, sizeof(max_sv));
    max_sv.est_slot = 100U;
    max_sv.prev_s_bytes = UINT32_MAX;
    max_sv.cur_s_bytes = UINT32_MAX;
    assert(session_rate_bps(&max_sv, 400U) == UINT_MAX);
    assert(session_rate_bps(&max_sv, 402U) == UINT_MAX);
    assert(session_rate_bps(&max_sv, 404U) == UINT_MAX);

    mock_ctl_reset();
    printf("[PASS] prop_13_ttl_saturation_and_rate_saturation (%d randomized trials)\n", trials);
}

/* ---------- Property 14: Sorted load_name_table & Binary-Search lookup_name Parity ---------- */
static const char *ref_lookup_name_linear(const struct name_ent *tab, int n, __u64 hash)
{
    if (hash == xdns_hash_domain("[static]"))
        return "[static]";
    for (int i = 0; i < n; i++) {
        if (tab[i].hash == hash)
            return tab[i].name;
    }
    return NULL;
}

static void prop_14_sorted_lookup_name_parity(void)
{
    static const int sizes[] = { 0, 1, 2, 3, 7, 16, 65, 250 };
    char old_cwd[PATH_MAX];
    assert(getcwd(old_cwd, sizeof(old_cwd)) != NULL);

    char tmp_dir[] = "/tmp/xdns_prop_nametab_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);
    assert(chdir(tmp_dir) == 0);

    /* Guard empty/NULL calls first */
    assert(lookup_name(NULL, 0, 12345ULL) == NULL);
    assert(strcmp(lookup_name(NULL, 0, xdns_hash_domain("[static]")), "[static]") == 0);

    int total_lookups = 0;
    for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
        int ndoms = sizes[s];
        FILE *fp = fopen("proxy_domains.txt", "w");
        assert(fp != NULL);
        fprintf(fp, "# property test name table size=%d\n\n", ndoms);

        char (*expected)[256] = ndoms > 0 ? calloc((size_t)ndoms, sizeof(*expected)) : NULL;
        for (int i = 0; i < ndoms; i++) {
            char raw[256];
            gen_random_rfc1035_domain(raw, sizeof(raw), 1, 4, 16, 96, 0);
            normalize_domain(raw, expected[i], sizeof(expected[i]));
            assert(expected[i][0] != '\0');
            if ((i % 3) == 0)
                fprintf(fp, "  *.%s. # comment\n", raw);
            else if ((i % 3) == 1)
                fprintf(fp, ".%s\n", raw);
            else
                fprintf(fp, "%s\n", raw);
            if ((i % 11) == 0)
                fprintf(fp, "%s\n", expected[i]); /* duplicate entry */
            if ((i % 17) == 0)
                fprintf(fp, "bad_invalid..domain\n"); /* invalid entry skipped */
        }
        fclose(fp);

        struct name_ent *tab = NULL;
        int ntab = 0;
        int ret_n = load_name_table(&tab, &ntab);
        assert(ret_n == ntab);
        assert(ntab >= ndoms);

        /* Verify ascending hash order */
        for (int i = 1; i < ntab; i++)
            assert(tab[i - 1].hash <= tab[i].hash);

        /* Verify exact parity with linear scan for every inserted domain */
        for (int i = 0; i < ndoms; i++) {
            __u64 h = xdns_hash_domain(expected[i]);
            const char *got = lookup_name(tab, ntab, h);
            const char *ref = ref_lookup_name_linear(tab, ntab, h);
            assert(got != NULL && ref != NULL);
            assert(strcmp(got, ref) == 0);
            assert(strcmp(got, expected[i]) == 0);
            total_lookups++;
        }

        /* Verify static sentinel and boundary / absent hashes */
        __u64 static_h = xdns_hash_domain("[static]");
        assert(strcmp(lookup_name(tab, ntab, static_h), "[static]") == 0);

        __u64 probe_hashes[36];
        probe_hashes[0] = 0ULL;
        probe_hashes[1] = UINT64_MAX;
        probe_hashes[2] = (ntab > 0 && tab[0].hash > 0) ? (tab[0].hash - 1ULL) : 42ULL;
        probe_hashes[3] = (ntab > 0 && tab[ntab - 1].hash < UINT64_MAX) ? (tab[ntab - 1].hash + 1ULL) : 99ULL;
        for (size_t k = 4; k < 36; k++)
            probe_hashes[k] = rng_u64();

        for (size_t k = 0; k < 36; k++) {
            const char *got = lookup_name(tab, ntab, probe_hashes[k]);
            const char *ref = ref_lookup_name_linear(tab, ntab, probe_hashes[k]);
            if (ref == NULL)
                assert(got == NULL);
            else
                assert(got != NULL && strcmp(got, ref) == 0);
            total_lookups++;
        }

        free(tab);
        free(expected);
        unlink("proxy_domains.txt");
    }

    assert(chdir(old_cwd) == 0);
    rmdir(tmp_dir);
    printf("[PASS] prop_14_sorted_lookup_name_parity (%d lookups across %zu table sizes)\n",
           total_lookups, sizeof(sizes) / sizeof(sizes[0]));
}

int main(void)
{
    prop_rng_init();
    prop_01_abi_layout_invariants();
    prop_02_ipv4_fast_parse_parity();
    prop_03_cidr_canonicalization_and_lpm();
    prop_04_domain_norm_rfc1035_and_fnv1a();
    prop_05_qname_wire_bounds_and_suffix_hashes();
    prop_06_dns_skip_name_and_answer_rr_bounds();
    prop_07_dns_type_a_only_interception();
    prop_08_bogon_rebinding_and_static_protection();
    prop_09_ctl_load_reload_convergence_idempotence();
    prop_10_tc_act_unspec_protocol_and_csum();
    prop_11_dns_spoof_and_udp_nat_invariants();
    prop_12_tcp_session_rate_and_connect4_invariants();
    prop_13_ttl_saturation_and_rate_saturation();
    prop_14_sorted_lookup_name_parity();

    free_skb_buffers();
    if (g_saved_stdout >= 0) close(g_saved_stdout);
    if (g_saved_stderr >= 0) close(g_saved_stderr);
    if (g_devnull_fd >= 0) close(g_devnull_fd);
    printf("All xdns-bpf property tests passed!\n");
    return 0;
}
