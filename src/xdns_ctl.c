#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <limits.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <time.h>
#include <linux/bpf.h>

#include "xdns_bpf.h"
#include "xdns_hash.h"

#define BPF_FS_TC_PATH   "/sys/fs/bpf/tc/globals"
#define BPF_FS_HOST_PATH "/sys/fs/bpf"

#define XDNS_DEFAULT_MAX_DOMAINS   10240U
#define XDNS_DEFAULT_MAX_IPS       32768U
#define XDNS_DEFAULT_MAX_CIDRS     512U
#define XDNS_DEFAULT_MAX_SESSIONS  65536U

#ifndef XDNS_CTL_TEST_MOCK_BPF
static int bpf_sys(int cmd, union bpf_attr *attr)
{
    return (int)syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}
#else
static int bpf_sys(int cmd, union bpf_attr *attr);
#endif

static int bpf_open_map(const char *name)
{
    char path[256];
    union bpf_attr attr;
    int n;

    /* 1. Prefer tc/globals path (TC & pinned host maps) */
    n = snprintf(path, sizeof(path), "%s/%s", BPF_FS_TC_PATH, name);
    if (n > 0 && (size_t)n < sizeof(path)) {
        memset(&attr, 0, sizeof(attr));
        attr.pathname = (__u64)(long)path;
        int fd = bpf_sys(BPF_OBJ_GET, &attr);
        if (fd >= 0)
            return fd;
    }

    /* 2. Fallback to root BPF FS (/sys/fs/bpf) */
    n = snprintf(path, sizeof(path), "%s/%s", BPF_FS_HOST_PATH, name);
    if (n > 0 && (size_t)n < sizeof(path)) {
        memset(&attr, 0, sizeof(attr));
        attr.pathname = (__u64)(long)path;
        return bpf_sys(BPF_OBJ_GET, &attr);
    }

    return -1;
}

static int bpf_map_update(int fd, const void *key, const void *value, __u64 flags)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (__u32)fd;
    attr.key = (__u64)(long)key;
    attr.value = (__u64)(long)value;
    attr.flags = flags;
    return bpf_sys(BPF_MAP_UPDATE_ELEM, &attr);
}

static int bpf_map_lookup(int fd, const void *key, void *value)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (__u32)fd;
    attr.key = (__u64)(long)key;
    attr.value = (__u64)(long)value;
    return bpf_sys(BPF_MAP_LOOKUP_ELEM, &attr);
}

static int bpf_map_delete(int fd, const void *key)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (__u32)fd;
    attr.key = (__u64)(long)key;
    return bpf_sys(BPF_MAP_DELETE_ELEM, &attr);
}

static int bpf_map_get_next_key(int fd, const void *key, void *next_key)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (__u32)fd;
    attr.key = (__u64)(long)key;
    attr.next_key = (__u64)(long)next_key;
    return bpf_sys(BPF_MAP_GET_NEXT_KEY, &attr);
}

static __u32 bpf_map_max_entries(int fd, __u32 fallback)
{
    struct bpf_map_info info;
    union bpf_attr attr;
    memset(&info, 0, sizeof(info));
    memset(&attr, 0, sizeof(attr));
    attr.info.bpf_fd = (__u32)fd;
    attr.info.info_len = sizeof(info);
    attr.info.info = (__u64)(long)&info;
    if (bpf_sys(BPF_OBJ_GET_INFO_BY_FD, &attr) == 0 && info.max_entries > 0)
        return info.max_entries;
    return fallback;
}

static int xdns_grow_array_min(void **buf, size_t *cap, size_t elem_size, size_t min_cap)
{
    if (!buf || !cap || elem_size == 0)
        return -1;
    size_t old_cap = *cap;
    if (old_cap > SIZE_MAX / 2 / elem_size)
        return -1;
    size_t new_cap = old_cap ? old_cap * 2 : 64;
    if (min_cap > new_cap) {
        if (min_cap > SIZE_MAX / elem_size)
            return -1;
        new_cap = min_cap;
    }
    if (new_cap > SIZE_MAX / elem_size)
        return -1;

    void *tmp = realloc(*buf, new_cap * elem_size);
    if (!tmp)
        return -1;

    *buf = tmp;
    *cap = new_cap;
    return 0;
}

static int xdns_grow_array(void **buf, size_t *cap, size_t elem_size)
{
    return xdns_grow_array_min(buf, cap, elem_size, 0);
}

static inline uint32_t xdns_mix32(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x;
}

static inline uint64_t xdns_mix64(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static int xdns_parse_ipv4_fast(const char *s, __u32 *out)
{
    if (!s || !out)
        return 0;
    const unsigned char *p = (const unsigned char *)s;
    uint32_t octets[4];
    for (int i = 0; i < 4; i++) {
        if (*p < '0' || *p > '9')
            return 0;
        if (*p == '0' && p[1] >= '0' && p[1] <= '9')
            return 0; /* match inet_pton: reject leading zeros */
        uint32_t val = (uint32_t)(*p++ - '0');
        if (*p >= '0' && *p <= '9') {
            val = val * 10U + (uint32_t)(*p++ - '0');
            if (*p >= '0' && *p <= '9') {
                val = val * 10U + (uint32_t)(*p++ - '0');
                if (*p >= '0' && *p <= '9')
                    return 0;
            }
        }
        if (val > 255U)
            return 0;
        octets[i] = val;
        if (i < 3) {
            if (*p != '.')
                return 0;
            p++;
        }
    }
    if (*p != '\0')
        return 0;
    uint32_t host_order = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    *out = htonl(host_order);
    return 1;
}

static int xdns_next_token63(const char *line, char out[64])
{
    if (!line || !out)
        return 0;
    const unsigned char *p = (const unsigned char *)line;
    while (*p && isspace(*p))
        p++;
    if (*p == '\0')
        return 0;
    size_t n = 0;
    while (*p && !isspace(*p) && n < 63)
        out[n++] = (char)*p++;
    out[n] = '\0';
    return 1;
}

/* Open-addressed hash sets (load factor <= 0.5, power-of-2 capacity) */
struct xdns_u32_set {
    size_t cap;
    size_t count;
    __u32 *keys;
    uint8_t *used;
};

static int xdns_u32_set_init(struct xdns_u32_set *s, size_t init_cap)
{
    s->cap = init_cap;
    s->count = 0;
    s->keys = calloc(init_cap, sizeof(*s->keys));
    s->used = calloc(init_cap, sizeof(*s->used));
    if (!s->keys || !s->used) {
        free(s->keys);
        free(s->used);
        s->keys = NULL;
        s->used = NULL;
        s->cap = 0;
        return -1;
    }
    return 0;
}

static void xdns_u32_set_free(struct xdns_u32_set *s)
{
    if (!s)
        return;
    free(s->keys);
    free(s->used);
    s->keys = NULL;
    s->used = NULL;
    s->cap = 0;
    s->count = 0;
}

static int xdns_u32_set_contains(const struct xdns_u32_set *s, __u32 key)
{
    if (!s || !s->used || s->cap == 0)
        return 0;
    size_t mask = s->cap - 1;
    size_t idx = (size_t)xdns_mix32(key) & mask;
    for (size_t step = 0; step < s->cap; step++) {
        if (!s->used[idx])
            return 0;
        if (s->keys[idx] == key)
            return 1;
        idx = (idx + 1) & mask;
    }
    return 0;
}

static int xdns_u32_set_rehash(struct xdns_u32_set *s, size_t new_cap)
{
    if (new_cap == 0 || new_cap > SIZE_MAX / sizeof(*s->keys))
        return -1;
    __u32 *nkeys = calloc(new_cap, sizeof(*nkeys));
    uint8_t *nused = calloc(new_cap, sizeof(*nused));
    if (!nkeys || !nused) {
        free(nkeys);
        free(nused);
        return -1;
    }
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->used[i])
            continue;
        size_t idx = (size_t)xdns_mix32(s->keys[i]) & mask;
        while (nused[idx])
            idx = (idx + 1) & mask;
        nused[idx] = 1;
        nkeys[idx] = s->keys[i];
    }
    free(s->keys);
    free(s->used);
    s->keys = nkeys;
    s->used = nused;
    s->cap = new_cap;
    return 0;
}

static int xdns_u32_set_insert(struct xdns_u32_set *s, __u32 key)
{
    if ((s->count + 1) * 2 > s->cap) {
        if (s->cap > SIZE_MAX / 2)
            return -1;
        if (xdns_u32_set_rehash(s, s->cap * 2) != 0)
            return -1;
    }
    size_t mask = s->cap - 1;
    size_t idx = (size_t)xdns_mix32(key) & mask;
    for (size_t step = 0; step < s->cap; step++) {
        if (!s->used[idx]) {
            s->used[idx] = 1;
            s->keys[idx] = key;
            s->count++;
            return 1;
        }
        if (s->keys[idx] == key)
            return 0;
        idx = (idx + 1) & mask;
    }
    return -1;
}

struct xdns_cidr_set {
    size_t cap;
    size_t count;
    struct xdns_cidr_key *keys;
    uint8_t *used;
};

static inline uint64_t xdns_cidr_pack(const struct xdns_cidr_key *k)
{
    return ((uint64_t)k->prefixlen << 32) | (uint64_t)k->addr;
}

static int xdns_cidr_set_init(struct xdns_cidr_set *s, size_t init_cap)
{
    s->cap = init_cap;
    s->count = 0;
    s->keys = calloc(init_cap, sizeof(*s->keys));
    s->used = calloc(init_cap, sizeof(*s->used));
    if (!s->keys || !s->used) {
        free(s->keys);
        free(s->used);
        s->keys = NULL;
        s->used = NULL;
        s->cap = 0;
        return -1;
    }
    return 0;
}

static void xdns_cidr_set_free(struct xdns_cidr_set *s)
{
    if (!s)
        return;
    free(s->keys);
    free(s->used);
    s->keys = NULL;
    s->used = NULL;
    s->cap = 0;
    s->count = 0;
}

static int xdns_cidr_set_contains(const struct xdns_cidr_set *s, const struct xdns_cidr_key *key)
{
    if (!s || !s->used || s->cap == 0)
        return 0;
    size_t mask = s->cap - 1;
    size_t idx = (size_t)xdns_mix64(xdns_cidr_pack(key)) & mask;
    for (size_t step = 0; step < s->cap; step++) {
        if (!s->used[idx])
            return 0;
        if (s->keys[idx].prefixlen == key->prefixlen && s->keys[idx].addr == key->addr)
            return 1;
        idx = (idx + 1) & mask;
    }
    return 0;
}

static int xdns_cidr_set_rehash(struct xdns_cidr_set *s, size_t new_cap)
{
    if (new_cap == 0 || new_cap > SIZE_MAX / sizeof(*s->keys))
        return -1;
    struct xdns_cidr_key *nkeys = calloc(new_cap, sizeof(*nkeys));
    uint8_t *nused = calloc(new_cap, sizeof(*nused));
    if (!nkeys || !nused) {
        free(nkeys);
        free(nused);
        return -1;
    }
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->used[i])
            continue;
        size_t idx = (size_t)xdns_mix64(xdns_cidr_pack(&s->keys[i])) & mask;
        while (nused[idx])
            idx = (idx + 1) & mask;
        nused[idx] = 1;
        nkeys[idx] = s->keys[i];
    }
    free(s->keys);
    free(s->used);
    s->keys = nkeys;
    s->used = nused;
    s->cap = new_cap;
    return 0;
}

static int xdns_cidr_set_insert(struct xdns_cidr_set *s, const struct xdns_cidr_key *key)
{
    if ((s->count + 1) * 2 > s->cap) {
        if (s->cap > SIZE_MAX / 2)
            return -1;
        if (xdns_cidr_set_rehash(s, s->cap * 2) != 0)
            return -1;
    }
    size_t mask = s->cap - 1;
    size_t idx = (size_t)xdns_mix64(xdns_cidr_pack(key)) & mask;
    for (size_t step = 0; step < s->cap; step++) {
        if (!s->used[idx]) {
            s->used[idx] = 1;
            s->keys[idx] = *key;
            s->count++;
            return 1;
        }
        if (s->keys[idx].prefixlen == key->prefixlen && s->keys[idx].addr == key->addr)
            return 0;
        idx = (idx + 1) & mask;
    }
    return -1;
}

struct xdns_u64_set {
    size_t cap;
    size_t count;
    __u64 *keys;
    uint8_t has_zero;
};

static int xdns_u64_set_init(struct xdns_u64_set *s, size_t init_cap)
{
    s->cap = init_cap;
    s->count = 0;
    s->has_zero = 0;
    s->keys = calloc(init_cap, sizeof(*s->keys));
    if (!s->keys) {
        s->cap = 0;
        return -1;
    }
    return 0;
}

static void xdns_u64_set_free(struct xdns_u64_set *s)
{
    if (!s)
        return;
    free(s->keys);
    s->keys = NULL;
    s->cap = 0;
    s->count = 0;
    s->has_zero = 0;
}

static inline int xdns_u64_set_contains(const struct xdns_u64_set *s, __u64 key)
{
    if (!s)
        return 0;
    if (key == 0)
        return s->has_zero ? 1 : 0;
    if (!s->keys || s->cap == 0)
        return 0;
    size_t mask = s->cap - 1;
    size_t idx = (size_t)xdns_mix64(key) & mask;
    const __u64 *keys = s->keys;
    for (size_t step = 0; step < s->cap; step++) {
        __u64 cur = keys[idx];
        if (cur == 0)
            return 0;
        if (cur == key)
            return 1;
        idx = (idx + 1) & mask;
    }
    return 0;
}

static int xdns_u64_set_rehash(struct xdns_u64_set *s, size_t new_cap)
{
    if (new_cap == 0 || new_cap > SIZE_MAX / sizeof(*s->keys))
        return -1;
    __u64 *nkeys = calloc(new_cap, sizeof(*nkeys));
    if (!nkeys)
        return -1;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < s->cap; i++) {
        __u64 k = s->keys[i];
        if (k == 0)
            continue;
        size_t idx = (size_t)xdns_mix64(k) & mask;
        while (nkeys[idx] != 0)
            idx = (idx + 1) & mask;
        nkeys[idx] = k;
    }
    free(s->keys);
    s->keys = nkeys;
    s->cap = new_cap;
    return 0;
}

static inline int xdns_u64_set_insert(struct xdns_u64_set *s, __u64 key)
{
    if (key == 0) {
        if (s->has_zero)
            return 0;
        s->has_zero = 1;
        return 1;
    }
    if ((s->count + 1) * 2 > s->cap) {
        if (s->cap > SIZE_MAX / 2)
            return -1;
        if (xdns_u64_set_rehash(s, s->cap * 2) != 0)
            return -1;
    }
    size_t mask = s->cap - 1;
    size_t idx = (size_t)xdns_mix64(key) & mask;
    __u64 *keys = s->keys;
    for (size_t step = 0; step < s->cap; step++) {
        __u64 cur = keys[idx];
        if (cur == 0) {
            keys[idx] = key;
            s->count++;
            return 1;
        }
        if (cur == key)
            return 0;
        idx = (idx + 1) & mask;
    }
    return -1;
}

static long xdns_parse_cpu_possible(const char *cpulist)
{
    if (!cpulist)
        return 0;

    const char *p = cpulist;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (*p == '\0')
        return 0;

    long total = 0;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\n' || *p == '\r' || *p == '\0')
            break;
        if (!isdigit((unsigned char)*p))
            return 0;

        char *end = NULL;
        errno = 0;
        long start = strtol(p, &end, 10);
        if (errno != 0 || end == p || start < 0 || start > 65535)
            return 0;

        long stop = start;
        if (*end == '-') {
            p = end + 1;
            if (!isdigit((unsigned char)*p))
                return 0;
            errno = 0;
            stop = strtol(p, &end, 10);
            if (errno != 0 || end == p || stop < start || stop > 65535)
                return 0;
        }

        total += (stop - start + 1);
        p = end;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == ',') {
            p++;
            if (*p == '\0' || *p == '\n' || *p == '\r')
                return 0;
        } else if (*p == '\n' || *p == '\r' || *p == '\0') {
            break;
        } else {
            return 0;
        }
    }

    return total;
}

static long get_possible_cpus(void)
{
    long ncpus = 0;
    FILE *fp = fopen("/sys/devices/system/cpu/possible", "r");
    if (fp) {
        char buf[512];
        if (fgets(buf, sizeof(buf), fp))
            ncpus = xdns_parse_cpu_possible(buf);
        fclose(fp);
    }

    long conf = sysconf(_SC_NPROCESSORS_CONF);
    if (conf > ncpus)
        ncpus = conf;

    long onln = sysconf(_SC_NPROCESSORS_ONLN);
    if (onln > ncpus)
        ncpus = onln;

    return ncpus >= 1 ? ncpus : 1;
}

static __u32 xdns_prefix_mask_be(int prefixlen)
{
    if (prefixlen <= 0)
        return 0;
    if (prefixlen >= 32)
        return htonl(0xFFFFFFFFU);
    return htonl(0xFFFFFFFFU << (32 - prefixlen));
}

static int xdns_parse_cidr(const char *str, struct xdns_cidr_key *out,
                           char *canonical, size_t canonical_sz)
{
    if (!str || !out)
        return -1;

    const char *slash = strchr(str, '/');
    if (!slash)
        return -1;

    char ip_part[64];
    size_t len = (size_t)(slash - str);
    if (len == 0 || len >= sizeof(ip_part))
        return -1;

    memcpy(ip_part, str, len);
    ip_part[len] = '\0';

    struct in_addr in;
    if (inet_pton(AF_INET, ip_part, &in) != 1)
        return -1;

    if (slash[1] == '\0' || !isdigit((unsigned char)slash[1]))
        return -1;
    char *endptr = NULL;
    errno = 0;
    long pfx = strtol(slash + 1, &endptr, 10);
    if (errno != 0 || *endptr != '\0' || pfx < 0 || pfx > 32)
        return -1;

    in.s_addr &= xdns_prefix_mask_be((int)pfx);
    out->prefixlen = (__u32)pfx;
    out->addr = in.s_addr;

    if (canonical && canonical_sz > 0) {
        char ip_buf[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &in, ip_buf, sizeof(ip_buf)))
            return -1;
        snprintf(canonical, canonical_sz, "%s/%ld", ip_buf, pfx);
    }
    return 0;
}

static int xdns_parse_endpoint(const char *ep, __u16 default_port,
                               __u32 *ip_out, __u16 *port_out)
{
    if (!ep || ep[0] == '\0' || !ip_out || !port_out)
        return -1;

    char buf[128];
    int n = snprintf(buf, sizeof(buf), "%s", ep);
    if (n <= 0 || (size_t)n >= sizeof(buf))
        return -1;

    long port = default_port;
    char *colon = strchr(buf, ':');
    if (colon) {
        *colon = '\0';
        const char *pstr = colon + 1;
        if (pstr[0] == '\0' || !isdigit((unsigned char)pstr[0]))
            return -1;
        char *endptr = NULL;
        errno = 0;
        port = strtol(pstr, &endptr, 10);
        if (errno != 0 || *endptr != '\0' || port < 1 || port > 65535)
            return -1;
    }

    struct in_addr in;
    if (inet_pton(AF_INET, buf, &in) != 1)
        return -1;

    *ip_out = in.s_addr;
    *port_out = htons((__u16)port);
    return 0;
}

static void print_usage(const char *prog)
{
    printf("xdns-ctl - Control CLI for xdns-bpf\n\n");
    printf("Usage: %s <command> [arguments]\n\n", prog);
    printf("Commands:\n");
    printf("  add-domain <domain> [file]         Add domain to kernel and persistent proxy domains\n");
    printf("  del-domain <domain> [file]         Remove domain from kernel and proxy domains file\n");
    printf("  add-ip <ipv4|cidr> [ttl_sec] [file]\n");
    printf("                                     Add static redirect IPv4/CIDR (default TTL: permanent)\n");
    printf("  del-ip <ipv4|cidr> [file]          Remove static redirect IPv4/CIDR\n");
    printf("  load-ips [file]                    Load static redirect IPs/CIDRs from file\n");
    printf("  list-domains [file]                List proxy domains and kernel map status\n");
    printf("  load-domains <file>                Batch load proxy domains file (additive)\n");
    printf("  reload-domains [file]              Replace kernel domains from file and clear resolved IPs\n");
    printf("  list-ips                           List hijacked IPs/CIDRs and steered traffic\n");
    printf("  clear-ips                          Clear all resolved IPs from kernel map\n");
    printf("  list-sessions                      List active transparent TCP proxy sessions\n");
    printf("  set-config <dns_ip:port> <tcp_ip:port> [enable:1|0] [udp_ip:port]\n");
    printf("                                     Configure xkcptun redirect endpoints\n");
    printf("  host-start [obj_file] [cgroup_dir] Start Host mode eBPF cgroup redirection\n");
    printf("  host-stop [cgroup_dir]             Stop Host mode eBPF cgroup redirection\n");
    printf("  status                             Report whether tc filters are attached\n");
    printf("  stats                              Display interception statistics\n");
    printf("\n");
}

static const char *get_default_domains_path(const char *user_file)
{
    if (user_file && user_file[0] != '\0')
        return user_file;
    if (access("/etc/xdns/proxy_domains.txt", F_OK) == 0 || access("/etc/xdns", W_OK) == 0)
        return "/etc/xdns/proxy_domains.txt";
    if (access("files/proxy_domains.txt", F_OK) == 0)
        return "files/proxy_domains.txt";
    return "proxy_domains.txt";
}

static const char *get_default_ips_path(const char *user_file)
{
    if (user_file && user_file[0] != '\0')
        return user_file;
    if (access("/etc/xdns/static_ips.txt", F_OK) == 0 || access("/etc/xdns", W_OK) == 0)
        return "/etc/xdns/static_ips.txt";
    if (access("files/static_ips.txt", F_OK) == 0)
        return "files/static_ips.txt";
    return "static_ips.txt";
}

static size_t xdns_est_pow2_cap(FILE *fp, size_t min_cap, size_t bytes_per_line, size_t max_cap)
{
    struct stat st;
    if (fstat(fileno(fp), &st) != 0 || st.st_size <= 0)
        return min_cap;
    size_t est_entries = (size_t)st.st_size / (bytes_per_line ? bytes_per_line : 16U);
    size_t target = est_entries * 2U + 16U;
    size_t cap = min_cap;
    while (cap < target && cap < max_cap)
        cap <<= 1;
    return cap;
}

/* Lookup table for single-pass RFC 1035 domain validation & lowercase FNV-1a:
 *   '0'..'9', 'a'..'z' -> lowercase ASCII value (>= '0')
 *   'A'..'Z'           -> lowercase ASCII value ('a'..'z', >= '0')
 *   '.'                -> '.' (46)
 *   '-'                -> '-' (45)
 *   ' ', '\t', '\r', '\n', '#', '\0' -> 1 (token terminator)
 *   all other bytes    -> 0 (invalid)
 */
static const uint8_t xdns_dom_lut[256] = {
    [0] = 1, ['\t'] = 1, ['\n'] = 1, ['\r'] = 1, [' '] = 1, ['#'] = 1,
    ['-'] = '-', ['.'] = '.',
    ['0'] = '0', ['1'] = '1', ['2'] = '2', ['3'] = '3', ['4'] = '4',
    ['5'] = '5', ['6'] = '6', ['7'] = '7', ['8'] = '8', ['9'] = '9',
    ['A'] = 'a', ['B'] = 'b', ['C'] = 'c', ['D'] = 'd', ['E'] = 'e',
    ['F'] = 'f', ['G'] = 'g', ['H'] = 'h', ['I'] = 'i', ['J'] = 'j',
    ['K'] = 'k', ['L'] = 'l', ['M'] = 'm', ['N'] = 'n', ['O'] = 'o',
    ['P'] = 'p', ['Q'] = 'q', ['R'] = 'r', ['S'] = 's', ['T'] = 't',
    ['U'] = 'u', ['V'] = 'v', ['W'] = 'w', ['X'] = 'x', ['Y'] = 'y',
    ['Z'] = 'z',
    ['a'] = 'a', ['b'] = 'b', ['c'] = 'c', ['d'] = 'd', ['e'] = 'e',
    ['f'] = 'f', ['g'] = 'g', ['h'] = 'h', ['i'] = 'i', ['j'] = 'j',
    ['k'] = 'k', ['l'] = 'l', ['m'] = 'm', ['n'] = 'n', ['o'] = 'o',
    ['p'] = 'p', ['q'] = 'q', ['r'] = 'r', ['s'] = 's', ['t'] = 't',
    ['u'] = 'u', ['v'] = 'v', ['w'] = 'w', ['x'] = 'x', ['y'] = 'y',
    ['z'] = 'z',
};

static inline const char *xdns_skip_to_next_line(const char *p, const char *limit)
{
    const char *nl = memchr(p, '\n', (size_t)(limit - p));
    return nl ? (nl + 1) : limit;
}

static inline int normalize_domain_and_hash_line(const char **pp, const char *limit, __u64 *hash_out)
{
    const char *p = *pp;

    while (p < limit && (*p == ' ' || *p == '\t'))
        p++;
    if (p >= limit) {
        *pp = limit;
        return 0;
    }
    if (*p == '\n') {
        *pp = p + 1;
        return 0;
    }
    if (*p == '\r' || *p == '#' || *p == '\0') {
        *pp = xdns_skip_to_next_line(p, limit);
        return 0;
    }

    if (*p == '*') {
        if (p + 1 < limit && p[1] == '.')
            p += 2;
    } else if (*p == '.') {
        p += 1;
    }

    const char *tok_start = p;
    const char *label_start = p;
    __u64 hash = XDNS_FNV1A_64_OFFSET;
    __u64 hash_before_dot = 0;

    for (; p < limit; p++) {
        uint8_t v = xdns_dom_lut[(unsigned char)*p];
        if (v >= '0') {
            hash ^= v;
            hash *= XDNS_FNV1A_64_PRIME;
        } else if (v == '.') {
            size_t llen = (size_t)(p - label_start);
            if (llen == 0 || llen > 63 || p[-1] == '-') {
                *pp = xdns_skip_to_next_line(p, limit);
                return -1;
            }
            hash_before_dot = hash;
            hash ^= '.';
            hash *= XDNS_FNV1A_64_PRIME;
            label_start = p + 1;
        } else if (v == '-') {
            if (p == label_start) {
                *pp = xdns_skip_to_next_line(p, limit);
                return -1;
            }
            hash ^= '-';
            hash *= XDNS_FNV1A_64_PRIME;
        } else if (v == 1) {
            break;
        } else {
            *pp = xdns_skip_to_next_line(p, limit);
            return -1;
        }
    }

    size_t tok_len = (size_t)(p - tok_start);
    size_t last_llen = (size_t)(p - label_start);

    if (p < limit && *p == '\n') {
        *pp = p + 1;
    } else {
        const char *tail = p;
        while (tail < limit && (*tail == ' ' || *tail == '\t'))
            tail++;
        if (tail < limit && *tail != '\r' && *tail != '\n' && *tail != '#' && *tail != '\0') {
            *pp = xdns_skip_to_next_line(tail, limit);
            return -1;
        }
        *pp = (tail < limit && *tail == '\n') ? (tail + 1) : xdns_skip_to_next_line(tail, limit);
    }

    if (tok_len == 0)
        return -1;
    if (last_llen == 0) {
        hash = hash_before_dot;
        tok_len--;
    } else if (last_llen > 63 || p[-1] == '-') {
        return -1;
    }
    if (tok_len == 0 || tok_len > 253)
        return -1;

    *hash_out = hash;
    return 1;
}

static inline int normalize_domain_and_hash(const char *in, __u64 *hash_out)
{
    if (!in)
        return 0;
    const char *p = in;
    const char *limit = in + strlen(in);
    return normalize_domain_and_hash_line(&p, limit, hash_out);
}

/* Normalize and strictly validate an RFC 1035 domain name:
 * - Strips leading whitespace, optional leading "*." or ".", and at most one trailing "." (FQDN)
 * - Lowercases ASCII letters
 * - Rejects trailing non-comment tokens, total length > 253 (or == 0), empty labels (".."),
 *   labels > 63 bytes, leading/trailing '-' in any label, and any char outside [a-z0-9-.]
 */
static void normalize_domain(const char *in, char *out, size_t maxlen)
{
    if (!out || maxlen == 0)
        return;
    out[0] = '\0';
    if (!in)
        return;

    while (*in == ' ' || *in == '\t')
        in++;
    if (*in == '\0' || *in == '\r' || *in == '\n' || *in == '#')
        return;

    /* Strip leading *. or . if user specified wildcard prefix */
    if (in[0] == '*' && in[1] == '.')
        in += 2;
    else if (in[0] == '.')
        in += 1;

    const char *tok_start = in;
    while (*in && *in != ' ' && *in != '\t' && *in != '\r' && *in != '\n' && *in != '#')
        in++;
    size_t tok_len = (size_t)(in - tok_start);

    /* Ensure only whitespace or # comment follows on the line */
    while (*in == ' ' || *in == '\t')
        in++;
    if (*in != '\0' && *in != '\r' && *in != '\n' && *in != '#')
        return;

    /* Strip at most one trailing dot (FQDN root label) */
    if (tok_len > 0 && tok_start[tok_len - 1] == '.')
        tok_len--;

    if (tok_len == 0 || tok_len > 253 || tok_len >= maxlen)
        return;

    size_t label_len = 0;
    for (size_t i = 0; i < tok_len; i++) {
        char c = tok_start[i];
        if (c >= 'A' && c <= 'Z')
            c = (char)(c + ('a' - 'A'));

        if (c == '.') {
            if (label_len == 0 || out[i - 1] == '-') {
                out[0] = '\0';
                return;
            }
            out[i] = '.';
            label_len = 0;
            continue;
        }

        int ok_char = ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-');
        if (!ok_char || (label_len == 0 && c == '-')) {
            out[0] = '\0';
            return;
        }
        label_len++;
        if (label_len > 63) {
            out[0] = '\0';
            return;
        }
        out[i] = c;
    }

    if (label_len == 0 || out[tok_len - 1] == '-') {
        out[0] = '\0';
        return;
    }
    out[tok_len] = '\0';
}

static FILE *open_atomic_tmpfile(const char *target_file, char *tmp_path, size_t tmp_cap)
{
    int n = snprintf(tmp_path, tmp_cap, "%s.tmp.XXXXXX", target_file);
    if (n < 0 || (size_t)n >= tmp_cap) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    int tfd = mkstemp(tmp_path);
    if (tfd < 0)
        return NULL;

    struct stat st;
    mode_t mode = 0644;
    if (stat(target_file, &st) == 0)
        mode = st.st_mode & 0777;
    (void)fchmod(tfd, mode);

    FILE *wfp = fdopen(tfd, "w");
    if (!wfp) {
        int saved = errno;
        close(tfd);
        unlink(tmp_path);
        errno = saved;
        return NULL;
    }
    return wfp;
}

static int commit_atomic_tmpfile(FILE *wfp, const char *tmp_path, const char *target_file)
{
    if (ferror(wfp) || fflush(wfp) != 0) {
        int saved = errno ? errno : EIO;
        fclose(wfp);
        unlink(tmp_path);
        errno = saved;
        return -1;
    }
    if (fsync(fileno(wfp)) != 0) {
        int saved = errno;
        fclose(wfp);
        unlink(tmp_path);
        errno = saved;
        return -1;
    }
    if (fclose(wfp) != 0) {
        int saved = errno;
        unlink(tmp_path);
        errno = saved;
        return -1;
    }
    if (rename(tmp_path, target_file) != 0) {
        int saved = errno;
        unlink(tmp_path);
        errno = saved;
        return -1;
    }
    return 0;
}

static int persist_domain_add_atomic(const char *target_file, const char *norm, int *already_in_file)
{
    *already_in_file = 0;

    FILE *fp = fopen(target_file, "r");
    if (!fp && errno != ENOENT)
        return -1;

    if (fp) {
        char line[512];
        while (fgets(line, sizeof(line), fp)) {
            char existing[256];
            normalize_domain(line, existing, sizeof(existing));
            if (existing[0] != '\0' && strcmp(existing, norm) == 0) {
                *already_in_file = 1;
                fclose(fp);
                return 0;
            }
        }
        if (ferror(fp)) {
            fclose(fp);
            errno = EIO;
            return -1;
        }
        rewind(fp);
    }

    char tmp_path[PATH_MAX];
    FILE *wfp = open_atomic_tmpfile(target_file, tmp_path, sizeof(tmp_path));
    if (!wfp) {
        if (fp)
            fclose(fp);
        return -1;
    }

    int last_ch = '\n';
    if (fp) {
        int ch;
        while ((ch = fgetc(fp)) != EOF) {
            if (fputc(ch, wfp) == EOF) {
                int saved = errno ? errno : EIO;
                fclose(fp);
                fclose(wfp);
                unlink(tmp_path);
                errno = saved;
                return -1;
            }
            last_ch = ch;
        }
        if (ferror(fp)) {
            fclose(fp);
            fclose(wfp);
            unlink(tmp_path);
            errno = EIO;
            return -1;
        }
        fclose(fp);
    }

    if (last_ch != '\n' && fputc('\n', wfp) == EOF) {
        int saved = errno ? errno : EIO;
        fclose(wfp);
        unlink(tmp_path);
        errno = saved;
        return -1;
    }
    if (fprintf(wfp, "%s\n", norm) < 0) {
        int saved = errno ? errno : EIO;
        fclose(wfp);
        unlink(tmp_path);
        errno = saved;
        return -1;
    }

    return commit_atomic_tmpfile(wfp, tmp_path, target_file);
}

static int cmd_add_domain(const char *domain, const char *file)
{
    char norm[256];
    normalize_domain(domain, norm, sizeof(norm));
    if (norm[0] == '\0') {
        fprintf(stderr, "Error: Invalid domain name '%s'\n", domain ? domain : "");
        return 1;
    }

    int fd = bpf_open_map("xdns_domains");
    if (fd < 0) {
        perror("Failed to open xdns_domains map");
        return 1;
    }

    /* Atomically persist to domains file before mutating kernel state */
    const char *target_file = get_default_domains_path(file);
    int already_in_file = 0;
    if (persist_domain_add_atomic(target_file, norm, &already_in_file) != 0) {
        fprintf(stderr, "Error: Could not persist '%s' to %s: %s\n",
                norm, target_file, strerror(errno));
        close(fd);
        return 1;
    }

    __u64 hash = xdns_hash_domain(norm);
    __u8 val = 1;
    if (bpf_map_update(fd, &hash, &val, BPF_ANY) < 0) {
        perror("Failed to update domains map");
        close(fd);
        return 1;
    }
    close(fd);

    printf("Kernel: Activated '%s' (hash: 0x%016llx)\n", norm, (unsigned long long)hash);
    if (!already_in_file) {
        printf("File  : Appended '%s' to %s\n", norm, target_file);
    } else {
        printf("File  : Domain '%s' already exists in %s\n", norm, target_file);
    }

    return 0;
}

static int cmd_del_domain(const char *domain, const char *file)
{
    char norm[256];
    normalize_domain(domain, norm, sizeof(norm));
    if (norm[0] == '\0') {
        fprintf(stderr, "Error: Invalid domain name '%s'\n", domain ? domain : "");
        return 1;
    }

    int fd = bpf_open_map("xdns_domains");
    if (fd < 0) {
        perror("Failed to open xdns_domains map");
        return 1;
    }
    __u64 hash = xdns_hash_domain(norm);
    if (bpf_map_delete(fd, &hash) < 0) {
        printf("Kernel: Domain '%s' was not active in domains map\n", norm);
    } else {
        printf("Kernel: Removed '%s' from active domains\n", norm);
    }
    close(fd);

    /* Atomically remove from domains file if present */
    const char *target_file = get_default_domains_path(file);
    FILE *fp = fopen(target_file, "r");
    if (!fp) {
        if (errno == ENOENT)
            return 0;
        fprintf(stderr, "Error: Could not open %s: %s\n", target_file, strerror(errno));
        return 1;
    }

    char tmp_path[PATH_MAX];
    FILE *wfp = open_atomic_tmpfile(target_file, tmp_path, sizeof(tmp_path));
    if (!wfp) {
        fclose(fp);
        fprintf(stderr, "Error: Could not create temporary file for %s: %s\n",
                target_file, strerror(errno));
        return 1;
    }

    char line[512];
    int removed = 0;
    while (fgets(line, sizeof(line), fp)) {
        char existing[256];
        normalize_domain(line, existing, sizeof(existing));
        if (existing[0] != '\0' && strcmp(existing, norm) == 0) {
            removed = 1;
            continue;
        }
        if (fputs(line, wfp) == EOF) {
            int saved = errno ? errno : EIO;
            fclose(fp);
            fclose(wfp);
            unlink(tmp_path);
            fprintf(stderr, "Error: Write failure updating %s: %s\n", target_file, strerror(saved));
            return 1;
        }
    }
    if (ferror(fp)) {
        fclose(fp);
        fclose(wfp);
        unlink(tmp_path);
        fprintf(stderr, "Error: Read failure on %s\n", target_file);
        return 1;
    }
    fclose(fp);

    if (removed) {
        if (commit_atomic_tmpfile(wfp, tmp_path, target_file) != 0) {
            fprintf(stderr, "Error: Could not update %s: %s\n", target_file, strerror(errno));
            return 1;
        }
        printf("File  : Removed '%s' from %s\n", norm, target_file);
    } else {
        fclose(wfp);
        unlink(tmp_path);
        printf("File  : Domain '%s' was not found in %s\n", norm, target_file);
    }

    return 0;
}

static __u64 xdns_calc_expire_ts(__u64 now_ns, long ttl_sec)
{
    if (ttl_sec <= 0)
        return UINT64_MAX;
    if (now_ns >= UINT64_MAX - 1ULL ||
        (__u64)ttl_sec >= (UINT64_MAX - 1ULL - now_ns) / 1000000000ULL)
        return UINT64_MAX - 1ULL;
    return now_ns + (__u64)ttl_sec * 1000000000ULL;
}

static int cmd_add_ip(const char *ip_str, const char *ttl_str, const char *file)
{
    const char *slash = strchr(ip_str, '/');
    if (slash) {
        struct xdns_cidr_key ckey;
        char canonical_cidr[64];
        if (xdns_parse_cidr(ip_str, &ckey, canonical_cidr, sizeof(canonical_cidr)) != 0) {
            fprintf(stderr, "Error: Invalid IPv4 CIDR '%s'\n", ip_str);
            return 1;
        }

        const char *persist_arg = file;
        long ttl_sec = 0;
        if (ttl_str && ttl_str[0] != '\0') {
            char *endptr = NULL;
            errno = 0;
            long parsed_ttl = strtol(ttl_str, &endptr, 10);
            if (errno == 0 && *endptr == '\0') {
                if (parsed_ttl < 0) {
                    fprintf(stderr, "Error: Invalid TTL '%s', must be a non-negative integer\n", ttl_str);
                    return 1;
                }
                ttl_sec = parsed_ttl;
            } else if (!persist_arg || persist_arg[0] == '\0') {
                persist_arg = ttl_str;
            }
        }

        int cfd = bpf_open_map("xdns_cidr_set");
        if (cfd < 0) {
            perror("Failed to open xdns_cidr_set map");
            return 1;
        }
        __u8 val = 1;
        if (bpf_map_update(cfd, &ckey, &val, BPF_ANY) < 0) {
            perror("Failed to update xdns_cidr_set map");
            close(cfd);
            return 1;
        }
        close(cfd);
        printf("Kernel: Activated redirect CIDR '%s' (permanent)\n", canonical_cidr);

        if (ttl_sec == 0) {
            const char *target_file = get_default_ips_path(persist_arg);
            int already = 0;
            FILE *fp = fopen(target_file, "r");
            if (fp) {
                char line[256];
                while (fgets(line, sizeof(line), fp)) {
                    char ex[64];
                    if (sscanf(line, "%63s", ex) == 1 && ex[0] != '#') {
                        struct xdns_cidr_key ex_ckey;
                        if (xdns_parse_cidr(ex, &ex_ckey, NULL, 0) == 0 &&
                            ex_ckey.prefixlen == ckey.prefixlen &&
                            ex_ckey.addr == ckey.addr) {
                            already = 1;
                            break;
                        }
                    }
                }
                fclose(fp);
            }
            if (!already) {
                fp = fopen(target_file, "a");
                if (fp) {
                    fprintf(fp, "%s\n", canonical_cidr);
                    fclose(fp);
                    printf("File  : Appended '%s' to %s\n", canonical_cidr, target_file);
                } else {
                    fprintf(stderr, "Error: Could not write to %s: %s\n", target_file, strerror(errno));
                    return 1;
                }
            } else {
                printf("File  : CIDR '%s' already exists in %s\n", canonical_cidr, target_file);
            }
        }
        return 0;
    }

    struct in_addr in;
    if (inet_pton(AF_INET, ip_str, &in) != 1) {
        fprintf(stderr, "Error: Invalid IPv4 address '%s'\n", ip_str);
        return 1;
    }
    char canonical_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &in, canonical_ip, sizeof(canonical_ip));

    int fd = bpf_open_map("xdns_ip_set");
    if (fd < 0) {
        perror("Failed to open xdns_ip_set map");
        return 1;
    }

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    __u64 now_ns = (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;

    __u64 expire_ts = 0xFFFFFFFFFFFFFFFFULL;
    long ttl_sec = 0;
    if (ttl_str && ttl_str[0] != '\0') {
        char *endptr = NULL;
        errno = 0;
        ttl_sec = strtol(ttl_str, &endptr, 10);
        if (errno != 0 || *endptr != '\0' || ttl_sec < 0) {
            fprintf(stderr, "Error: Invalid TTL '%s', must be a non-negative integer\n", ttl_str);
            close(fd);
            return 1;
        }
        if (ttl_sec > 0) {
            expire_ts = xdns_calc_expire_ts(now_ns, ttl_sec);
        }
    }

    __u32 key = in.s_addr;
    if (bpf_map_update(fd, &key, &expire_ts, BPF_ANY) < 0) {
        perror("Failed to update xdns_ip_set map");
        close(fd);
        return 1;
    }
    close(fd);

    int nfd = bpf_open_map("xdns_ip_name");
    if (nfd >= 0) {
        struct xdns_ip_name nm;
        nm.hash = xdns_hash_domain("[static]");
        bpf_map_update(nfd, &key, &nm, BPF_ANY);
        close(nfd);
    }

    if (ttl_sec > 0) {
        printf("Kernel: Activated redirect IP '%s' (TTL: %ld seconds)\n", canonical_ip, ttl_sec);
    } else {
        printf("Kernel: Activated redirect IP '%s' (permanent)\n", canonical_ip);
    }

    /* Persist to static_ips.txt if not temporary */
    if (ttl_sec == 0) {
        const char *target_file = get_default_ips_path(file);
        int already_in_file = 0;
        FILE *fp = fopen(target_file, "r");
        if (fp) {
            char line[256];
            while (fgets(line, sizeof(line), fp)) {
                char existing[64];
                if (sscanf(line, "%63s", existing) == 1 && existing[0] != '#') {
                    struct in_addr ex_in;
                    if (strchr(existing, '/') == NULL &&
                        inet_pton(AF_INET, existing, &ex_in) == 1 &&
                        ex_in.s_addr == in.s_addr) {
                        already_in_file = 1;
                        break;
                    }
                }
            }
            fclose(fp);
        }

        if (!already_in_file) {
            fp = fopen(target_file, "a");
            if (fp) {
                fprintf(fp, "%s\n", canonical_ip);
                fclose(fp);
                printf("File  : Appended '%s' to %s\n", canonical_ip, target_file);
            } else {
                fprintf(stderr, "Error: Could not write to %s: %s\n", target_file, strerror(errno));
                return 1;
            }
        } else {
            printf("File  : IP '%s' already exists in %s\n", canonical_ip, target_file);
        }
    }

    return 0;
}

static int cmd_del_ip(const char *ip_str, const char *file)
{
    int is_cidr = (strchr(ip_str, '/') != NULL);
    struct xdns_cidr_key ckey;
    struct in_addr in;
    char canonical_str[64];

    memset(&ckey, 0, sizeof(ckey));
    memset(&in, 0, sizeof(in));

    if (is_cidr) {
        if (xdns_parse_cidr(ip_str, &ckey, canonical_str, sizeof(canonical_str)) != 0) {
            fprintf(stderr, "Error: Invalid IPv4 CIDR '%s'\n", ip_str);
            return 1;
        }
        int cfd = bpf_open_map("xdns_cidr_set");
        if (cfd < 0) {
            perror("Failed to open xdns_cidr_set map");
            return 1;
        }
        int del_ret = bpf_map_delete(cfd, &ckey);
        close(cfd);
        if (del_ret < 0 && errno != ENOENT) {
            perror("Failed to delete CIDR from xdns_cidr_set map");
            return 1;
        }
        printf("Kernel: Removed redirect CIDR '%s'\n", canonical_str);
    } else {
        if (inet_pton(AF_INET, ip_str, &in) != 1) {
            fprintf(stderr, "Error: Invalid IPv4 address '%s'\n", ip_str);
            return 1;
        }
        inet_ntop(AF_INET, &in, canonical_str, sizeof(canonical_str));

        int fd = bpf_open_map("xdns_ip_set");
        if (fd < 0) {
            perror("Failed to open xdns_ip_set map");
            return 1;
        }

        __u32 key = in.s_addr;
        int del_ret = bpf_map_delete(fd, &key);
        close(fd);
        if (del_ret < 0 && errno != ENOENT) {
            perror("Failed to delete IP from xdns_ip_set map");
            return 1;
        }

        int nfd = bpf_open_map("xdns_ip_name");
        if (nfd >= 0) {
            bpf_map_delete(nfd, &key);
            close(nfd);
        }
        int tfd = bpf_open_map("xdns_ip_traffic");
        if (tfd >= 0) {
            bpf_map_delete(tfd, &key);
            close(tfd);
        }

        printf("Kernel: Removed redirect IP '%s'\n", canonical_str);
    }

    const char *target_file = get_default_ips_path(file);
    if (access(target_file, F_OK) == 0) {
        FILE *fp = fopen(target_file, "r");
        if (fp) {
            char temp_file[512];
            snprintf(temp_file, sizeof(temp_file), "%s.tmp", target_file);
            FILE *wfp = fopen(temp_file, "w");
            if (wfp) {
                char line[256];
                int removed = 0;
                while (fgets(line, sizeof(line), fp)) {
                    char existing[64];
                    if (sscanf(line, "%63s", existing) == 1 && existing[0] != '#') {
                        if (is_cidr) {
                            struct xdns_cidr_key ex_ckey;
                            if (xdns_parse_cidr(existing, &ex_ckey, NULL, 0) == 0 &&
                                ex_ckey.prefixlen == ckey.prefixlen &&
                                ex_ckey.addr == ckey.addr) {
                                removed = 1;
                                continue;
                            }
                        } else if (strchr(existing, '/') == NULL) {
                            struct in_addr ex_in;
                            if (inet_pton(AF_INET, existing, &ex_in) == 1 && ex_in.s_addr == in.s_addr) {
                                removed = 1;
                                continue;
                            }
                        }
                    }
                    fputs(line, wfp);
                }
                fclose(fp);
                fclose(wfp);
                if (removed) {
                    if (rename(temp_file, target_file) != 0) {
                        unlink(temp_file);
                        fprintf(stderr, "Error: Could not update %s: %s\n", target_file, strerror(errno));
                        return 1;
                    }
                    printf("File  : Removed '%s' from %s\n", canonical_str, target_file);
                } else {
                    unlink(temp_file);
                }
            } else {
                fclose(fp);
                fprintf(stderr, "Error: Could not create temp file %s: %s\n", temp_file, strerror(errno));
                return 1;
            }
        }
    }

    return 0;
}

static int cmd_load_ips(const char *file)
{
    const char *path = get_default_ips_path(file);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return 0;
    }
    (void)setvbuf(fp, NULL, _IOFBF, 65536);

    size_t ip_ht_cap = xdns_est_pow2_cap(fp, 128, 12, 262144);
    size_t file_cap = 64;
    __u32 *file_ips = malloc(file_cap * sizeof(__u32));
    size_t cidr_cap = 64;
    struct xdns_cidr_key *file_cidrs = malloc(cidr_cap * sizeof(*file_cidrs));
    struct xdns_u32_set ip_set = {0};
    struct xdns_cidr_set cidr_set = {0};
    if (!file_ips || !file_cidrs ||
        xdns_u32_set_init(&ip_set, ip_ht_cap) != 0 ||
        xdns_cidr_set_init(&cidr_set, 128) != 0) {
        fclose(fp);
        free(file_ips);
        free(file_cidrs);
        xdns_u32_set_free(&ip_set);
        xdns_cidr_set_free(&cidr_set);
        return 1;
    }
    size_t file_count = 0;
    size_t cidr_count = 0;

    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char ip_str[64];
        if (!xdns_next_token63(line, ip_str) || ip_str[0] == '#' || ip_str[0] == '\0')
            continue;
        if (strchr(ip_str, '/')) {
            struct xdns_cidr_key ckey;
            if (xdns_parse_cidr(ip_str, &ckey, NULL, 0) == 0) {
                int ins = xdns_cidr_set_insert(&cidr_set, &ckey);
                if (ins < 0 ||
                    (ins > 0 && cidr_count >= cidr_cap &&
                     xdns_grow_array((void **)&file_cidrs, &cidr_cap, sizeof(*file_cidrs)) != 0)) {
                    fclose(fp);
                    free(file_ips);
                    free(file_cidrs);
                    xdns_u32_set_free(&ip_set);
                    xdns_cidr_set_free(&cidr_set);
                    return 1;
                }
                if (ins > 0)
                    file_cidrs[cidr_count++] = ckey;
            }
            continue;
        }
        __u32 addr_be = 0;
        if (xdns_parse_ipv4_fast(ip_str, &addr_be)) {
            int ins = xdns_u32_set_insert(&ip_set, addr_be);
            if (ins < 0 ||
                (ins > 0 && file_count >= file_cap &&
                 xdns_grow_array((void **)&file_ips, &file_cap, sizeof(__u32)) != 0)) {
                fclose(fp);
                free(file_ips);
                free(file_cidrs);
                xdns_u32_set_free(&ip_set);
                xdns_cidr_set_free(&cidr_set);
                return 1;
            }
            if (ins > 0)
                file_ips[file_count++] = addr_be;
        }
    }
    fclose(fp);

    int fd = bpf_open_map("xdns_ip_set");
    if (fd < 0) {
        free(file_ips);
        free(file_cidrs);
        xdns_u32_set_free(&ip_set);
        xdns_cidr_set_free(&cidr_set);
        return 1;
    }
    int nfd = bpf_open_map("xdns_ip_name");
    int tfd = bpf_open_map("xdns_ip_traffic");
    int cfd = bpf_open_map("xdns_cidr_set");

    /* Scan existing kernel static entries, remove any not in file */
    size_t stale_cap = 64;
    __u32 *stale_ips = malloc(stale_cap * sizeof(__u32));
    if (!stale_ips) {
        free(file_ips);
        free(file_cidrs);
        xdns_u32_set_free(&ip_set);
        xdns_cidr_set_free(&cidr_set);
        close(fd);
        if (nfd >= 0) close(nfd);
        if (tfd >= 0) close(tfd);
        if (cfd >= 0) close(cfd);
        return 1;
    }
    size_t stale_count = 0;

    __u32 key, next_key;
    __u32 *cur_key = NULL;
    __u64 static_hash = xdns_hash_domain("[static]");
    __u32 max_ip_entries = bpf_map_max_entries(fd, XDNS_DEFAULT_MAX_IPS);

    for (__u32 iter = 0; iter < max_ip_entries && bpf_map_get_next_key(fd, cur_key, &next_key) == 0; iter++) {
        __u64 expire_ts = 0;
        int is_static = 0;
        if (bpf_map_lookup(fd, &next_key, &expire_ts) == 0) {
            if (expire_ts == 0xFFFFFFFFFFFFFFFFULL) {
                is_static = 1;
            }
        }
        if (is_static) {
            if (!xdns_u32_set_contains(&ip_set, next_key)) {
                if (stale_count >= stale_cap &&
                    xdns_grow_array((void **)&stale_ips, &stale_cap, sizeof(__u32)) != 0) {
                    free(stale_ips);
                    free(file_ips);
                    free(file_cidrs);
                    xdns_u32_set_free(&ip_set);
                    xdns_cidr_set_free(&cidr_set);
                    close(fd);
                    if (nfd >= 0) close(nfd);
                    if (tfd >= 0) close(tfd);
                    if (cfd >= 0) close(cfd);
                    return 1;
                }
                stale_ips[stale_count++] = next_key;
            }
        }
        key = next_key;
        cur_key = &key;
    }
    xdns_u32_set_free(&ip_set);

    int removed = 0;
    for (size_t i = 0; i < stale_count; i++) {
        __u32 del_k = stale_ips[i];
        if (bpf_map_delete(fd, &del_k) == 0) {
            removed++;
            if (nfd >= 0) bpf_map_delete(nfd, &del_k);
            if (tfd >= 0) bpf_map_delete(tfd, &del_k);
        }
    }
    free(stale_ips);

    /* Insert or refresh all IPs from file */
    int loaded = 0;
    __u64 expire_ts = 0xFFFFFFFFFFFFFFFFULL;
    for (size_t i = 0; i < file_count; i++) {
        __u32 ip_k = file_ips[i];
        if (bpf_map_update(fd, &ip_k, &expire_ts, BPF_ANY) == 0) {
            if (nfd >= 0) {
                struct xdns_ip_name nm;
                nm.hash = static_hash;
                bpf_map_update(nfd, &ip_k, &nm, BPF_ANY);
            }
            loaded++;
        }
    }
    free(file_ips);

    /* Sync CIDR rules if xdns_cidr_set is available */
    int cidrs_loaded = 0;
    int cidrs_removed = 0;
    if (cfd >= 0) {
        size_t stale_cidr_cap = 64;
        struct xdns_cidr_key *stale_cidrs = malloc(stale_cidr_cap * sizeof(*stale_cidrs));
        if (!stale_cidrs) {
            free(file_cidrs);
            xdns_cidr_set_free(&cidr_set);
            close(cfd);
            close(fd);
            if (nfd >= 0) close(nfd);
            if (tfd >= 0) close(tfd);
            return 1;
        }
        size_t stale_cidr_count = 0;

        struct xdns_cidr_key ckey, cnext;
        struct xdns_cidr_key *ccur = NULL;
        __u32 max_cidr_entries = bpf_map_max_entries(cfd, XDNS_DEFAULT_MAX_CIDRS);

        for (__u32 iter = 0; iter < max_cidr_entries && bpf_map_get_next_key(cfd, ccur, &cnext) == 0; iter++) {
            if (!xdns_cidr_set_contains(&cidr_set, &cnext)) {
                if (stale_cidr_count >= stale_cidr_cap &&
                    xdns_grow_array((void **)&stale_cidrs, &stale_cidr_cap, sizeof(*stale_cidrs)) != 0) {
                    free(stale_cidrs);
                    free(file_cidrs);
                    xdns_cidr_set_free(&cidr_set);
                    close(cfd);
                    close(fd);
                    if (nfd >= 0) close(nfd);
                    if (tfd >= 0) close(tfd);
                    return 1;
                }
                stale_cidrs[stale_cidr_count++] = cnext;
            }
            ckey = cnext;
            ccur = &ckey;
        }
        xdns_cidr_set_free(&cidr_set);

        for (size_t i = 0; i < stale_cidr_count; i++) {
            if (bpf_map_delete(cfd, &stale_cidrs[i]) == 0)
                cidrs_removed++;
        }
        free(stale_cidrs);

        __u8 cval = 1;
        for (size_t i = 0; i < cidr_count; i++) {
            if (bpf_map_update(cfd, &file_cidrs[i], &cval, BPF_ANY) == 0)
                cidrs_loaded++;
        }
        close(cfd);
    } else {
        xdns_cidr_set_free(&cidr_set);
        if (cidr_count > 0) {
            fprintf(stderr, "Warning: xdns_cidr_set map unavailable; skipped %zu CIDR rules\n", cidr_count);
        }
    }
    free(file_cidrs);

    close(fd);
    if (nfd >= 0) close(nfd);
    if (tfd >= 0) close(tfd);

    printf("Successfully synchronized static redirect entries: %d IPs (removed %d), %d CIDRs (removed %d) from %s\n",
           loaded, removed, cidrs_loaded, cidrs_removed, path);
    return 0;
}

static int parse_domains_file_hashes_with_set(const char *file, __u64 **out_hashes,
                                              size_t *out_count, struct xdns_u64_set *out_set)
{
    FILE *fp = fopen(file, "r");
    if (!fp) {
        perror("Failed to open domains file");
        return 1;
    }
    (void)setvbuf(fp, NULL, _IONBF, 0);

    size_t dom_ht_cap = xdns_est_pow2_cap(fp, 128, 20, 262144);
    size_t est_arr_cap = dom_ht_cap / 2;
    size_t cap = 64;
    __u64 *hashes = malloc(cap * sizeof(__u64));
    struct xdns_u64_set seen = {0};
    if (!hashes || xdns_u64_set_init(&seen, dom_ht_cap) != 0) {
        free(hashes);
        xdns_u64_set_free(&seen);
        fclose(fp);
        return 1;
    }
    size_t count = 0;

    char chunk[65536];
    size_t carry = 0;
    int skip_long_line = 0;

    for (;;) {
        size_t nread = fread(chunk + carry, 1, sizeof(chunk) - carry, fp);
        size_t avail = carry + nread;
        int eof = (nread == 0);
        if (avail == 0)
            break;

        const char *p = chunk;
        const char *end = chunk + avail;

        if (skip_long_line) {
            const char *nl = memchr(p, '\n', (size_t)(end - p));
            if (!nl) {
                carry = 0;
                if (eof)
                    break;
                continue;
            }
            p = nl + 1;
            skip_long_line = 0;
        }

        const char *limit = end;
        if (!eof) {
            const char *q = end;
            while (q > p && q[-1] != '\n')
                q--;
            if (q > p) {
                limit = q;
            } else if ((size_t)(end - p) == sizeof(chunk)) {
                __u64 h = 0;
                int rc = normalize_domain_and_hash_line(&p, end, &h);
                if (rc < 0) {
                    fprintf(stderr, "Warning: Skipping invalid domain entry in %s\n", file);
                } else if (rc > 0) {
                    int ins = xdns_u64_set_insert(&seen, h);
                    if (ins < 0 ||
                        (ins > 0 && count >= cap &&
                         xdns_grow_array_min((void **)&hashes, &cap, sizeof(__u64), est_arr_cap) != 0)) {
                        free(hashes);
                        xdns_u64_set_free(&seen);
                        fclose(fp);
                        return 1;
                    }
                    if (ins > 0)
                        hashes[count++] = h;
                }
                carry = 0;
                skip_long_line = 1;
                continue;
            } else {
                carry = (size_t)(end - p);
                if (p != chunk && carry > 0)
                    memmove(chunk, p, carry);
                continue;
            }
        }

        while (p < limit) {
            __u64 h = 0;
            int rc = normalize_domain_and_hash_line(&p, limit, &h);
            if (rc == 0)
                continue;
            if (rc < 0) {
                fprintf(stderr, "Warning: Skipping invalid domain entry in %s\n", file);
                continue;
            }
            int ins = xdns_u64_set_insert(&seen, h);
            if (ins < 0 ||
                (ins > 0 && count >= cap &&
                 xdns_grow_array_min((void **)&hashes, &cap, sizeof(__u64), est_arr_cap) != 0)) {
                free(hashes);
                xdns_u64_set_free(&seen);
                fclose(fp);
                return 1;
            }
            if (ins > 0)
                hashes[count++] = h;
        }

        carry = (size_t)(end - limit);
        if (carry > 0)
            memmove(chunk, limit, carry);
        if (eof)
            break;
    }

    if (ferror(fp)) {
        free(hashes);
        xdns_u64_set_free(&seen);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    *out_hashes = hashes;
    *out_count = count;
    if (out_set)
        *out_set = seen;
    else
        xdns_u64_set_free(&seen);
    return 0;
}

static int parse_domains_file_hashes(const char *file, __u64 **out_hashes, size_t *out_count)
{
    return parse_domains_file_hashes_with_set(file, out_hashes, out_count, NULL);
}

static int cmd_load_domains(const char *file)
{
    if (!file || file[0] == '\0') {
        fprintf(stderr, "Error: Missing domains file path\n");
        return 1;
    }
    __u64 *hashes = NULL;
    size_t count = 0;
    if (parse_domains_file_hashes(file, &hashes, &count) != 0)
        return 1;

    int fd = bpf_open_map("xdns_domains");
    if (fd < 0) {
        free(hashes);
        perror("Failed to open xdns_domains map");
        return 1;
    }

    int updated = 0;
    __u8 val = 1;
    for (size_t i = 0; i < count; i++) {
        if (bpf_map_update(fd, &hashes[i], &val, BPF_ANY) == 0)
            updated++;
    }
    free(hashes);
    close(fd);

    printf("Successfully loaded %d domains into proxy domain list\n", updated);
    return 0;
}

static int cmd_clear_ips(void)
{
    int fd = bpf_open_map("xdns_ip_set");
    if (fd < 0) {
        perror("Failed to open xdns_ip_set map");
        return 1;
    }
    int tfd = bpf_open_map("xdns_ip_traffic");
    int nfd = bpf_open_map("xdns_ip_name");

    size_t cap = 256;
    __u32 *to_delete = malloc(cap * sizeof(__u32));
    if (!to_delete) {
        close(fd);
        if (tfd >= 0) close(tfd);
        if (nfd >= 0) close(nfd);
        return 1;
    }
    size_t to_delete_count = 0;

    __u32 key, next_key;
    __u32 *cur_key = NULL;
    __u32 max_entries = bpf_map_max_entries(fd, XDNS_DEFAULT_MAX_IPS);

    for (__u32 iter = 0; iter < max_entries && bpf_map_get_next_key(fd, cur_key, &next_key) == 0; iter++) {
        __u64 expire_ts = 0;
        int is_static = 0;
        if (bpf_map_lookup(fd, &next_key, &expire_ts) == 0) {
            if (expire_ts == 0xFFFFFFFFFFFFFFFFULL) {
                is_static = 1;
            }
        }
        if (!is_static) {
            if (to_delete_count >= cap &&
                xdns_grow_array((void **)&to_delete, &cap, sizeof(__u32)) != 0) {
                free(to_delete);
                close(fd);
                if (tfd >= 0) close(tfd);
                if (nfd >= 0) close(nfd);
                return 1;
            }
            to_delete[to_delete_count++] = next_key;
        }
        key = next_key;
        cur_key = &key;
    }

    int deleted = 0;
    for (size_t i = 0; i < to_delete_count; i++) {
        __u32 del_k = to_delete[i];
        if (bpf_map_delete(fd, &del_k) == 0) {
            deleted++;
            if (tfd >= 0) bpf_map_delete(tfd, &del_k);
            if (nfd >= 0) bpf_map_delete(nfd, &del_k);
        }
    }
    free(to_delete);

    close(fd);
    if (tfd >= 0) close(tfd);
    if (nfd >= 0) close(nfd);

    printf("Cleared %d dynamic resolved IPs from xdns_ip_set (preserved static redirect IPs)\n", deleted);
    return 0;
}

static int cmd_reload_domains(const char *file)
{
    const char *path = get_default_domains_path(file);

    /* 1. Validate & parse target file BEFORE opening or mutating live BPF maps */
    __u64 *desired = NULL;
    size_t desired_count = 0;
    struct xdns_u64_set desired_set = {0};
    if (parse_domains_file_hashes_with_set(path, &desired, &desired_count, &desired_set) != 0)
        return 1;

    int fd = bpf_open_map("xdns_domains");
    if (fd < 0) {
        free(desired);
        xdns_u64_set_free(&desired_set);
        perror("Failed to open xdns_domains map");
        return 1;
    }

    /* 2. Upsert all desired domains FIRST so retained entries never leave the map */
    int loaded = 0;
    __u8 val = 1;
    for (size_t i = 0; i < desired_count; i++) {
        if (bpf_map_update(fd, &desired[i], &val, BPF_ANY) != 0) {
            perror("Failed to update xdns_domains map");
            free(desired);
            xdns_u64_set_free(&desired_set);
            close(fd);
            return 1;
        }
        loaded++;
    }
    free(desired);

    /* 3. Collect stale keys not present in desired_set, bounded by max_entries */
    size_t stale_cap = 64;
    __u64 *stale = malloc(stale_cap * sizeof(__u64));
    if (!stale) {
        xdns_u64_set_free(&desired_set);
        close(fd);
        return 1;
    }
    size_t stale_count = 0;

    __u64 key = 0, next_key = 0;
    __u64 *cur_key = NULL;
    __u32 max_entries = bpf_map_max_entries(fd, XDNS_DEFAULT_MAX_DOMAINS);

    for (__u32 iter = 0; iter < max_entries && bpf_map_get_next_key(fd, cur_key, &next_key) == 0; iter++) {
        if (!xdns_u64_set_contains(&desired_set, next_key)) {
            if (stale_count >= stale_cap &&
                xdns_grow_array((void **)&stale, &stale_cap, sizeof(__u64)) != 0) {
                free(stale);
                xdns_u64_set_free(&desired_set);
                close(fd);
                return 1;
            }
            stale[stale_count++] = next_key;
        }
        key = next_key;
        cur_key = &key;
    }
    xdns_u64_set_free(&desired_set);

    /* 4. Prune only stale keys */
    int removed = 0;
    for (size_t i = 0; i < stale_count; i++) {
        if (bpf_map_delete(fd, &stale[i]) == 0)
            removed++;
    }
    free(stale);
    close(fd);

    printf("Kernel domains synchronized from %s: loaded %d, removed %d\n",
           path, loaded, removed);

    /* Learned IPs belong to the previous domain set; drop them so traffic
     * is not still steered until TTL expiry. Static redirect IPs are preserved. */
    cmd_clear_ips();
    cmd_load_ips(NULL);
    return 0;
}

static int cmd_list_domains(const char *file)
{
    const char *path = file ? file : get_default_domains_path(NULL);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "Domains file not found: %s\n", path);
        return 1;
    }

    int fd = bpf_open_map("xdns_domains");

    printf("%-32s %-20s %-12s\n", "Domain", "FNV1a-64 Hash", "Kernel State");
    printf("--------------------------------------------------------------------\n");

    char line[256];
    int count = 0;
    int active_count = 0;
    while (fgets(line, sizeof(line), fp)) {
        char norm[256];
        normalize_domain(line, norm, sizeof(norm));
        if (norm[0] == '\0') continue;

        __u64 hash = xdns_hash_domain(norm);
        const char *state = "Not Loaded";
        if (fd >= 0) {
            __u8 val = 0;
            if (bpf_map_lookup(fd, &hash, &val) == 0 && val == 1) {
                state = "Active";
                active_count++;
            }
        } else {
            state = "Map Unloaded";
        }
        printf("%-32s 0x%016llx   %-12s\n", norm, (unsigned long long)hash, state);
        count++;
    }
    fclose(fp);
    if (fd >= 0) close(fd);

    printf("--------------------------------------------------------------------\n");
    printf("Total domains listed: %d (Active in kernel: %d)\n", count, active_count);
    return 0;
}

static void sum_ip_traffic(int tfd, __u32 ip, long ncpus, __u64 *packets, __u64 *bytes, __u64 *conns)
{
    *packets = *bytes = *conns = 0;
    if (tfd < 0 || ncpus < 1)
        return;
    struct xdns_ip_traffic *arr = calloc((size_t)ncpus, sizeof(*arr));
    if (!arr)
        return;
    if (bpf_map_lookup(tfd, &ip, arr) == 0) {
        for (long i = 0; i < ncpus; i++) {
            *packets += arr[i].packets;
            *bytes += arr[i].bytes;
            *conns += arr[i].connections;
        }
    }
    free(arr);
}

struct name_ent {
    __u64 hash;
    char name[256];
};

static int name_ent_cmp(const void *a, const void *b)
{
    const struct name_ent *ea = (const struct name_ent *)a;
    const struct name_ent *eb = (const struct name_ent *)b;
    if (ea->hash < eb->hash)
        return -1;
    if (ea->hash > eb->hash)
        return 1;
    return strcmp(ea->name, eb->name);
}

static int load_name_table(struct name_ent **out, int *nout)
{
    *out = NULL;
    *nout = 0;
    FILE *fp = fopen(get_default_domains_path(NULL), "r");
    if (!fp)
        return 0;
    struct name_ent *tab = NULL;
    size_t n = 0, cap = 0;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char norm[256];
        normalize_domain(line, norm, sizeof(norm));
        if (!norm[0])
            continue;
        if (n == cap) {
            if (xdns_grow_array((void **)&tab, &cap, sizeof(*tab)) != 0)
                break;
        }
        tab[n].hash = xdns_hash_domain(norm);
        size_t len = strlen(norm);
        memcpy(tab[n].name, norm, len + 1);
        n++;
    }
    fclose(fp);
    if (n > 1)
        qsort(tab, n, sizeof(*tab), name_ent_cmp);
    *out = tab;
    *nout = (int)n;
    return (int)n;
}

static const char *lookup_name(struct name_ent *tab, int n, __u64 hash)
{
    if (hash == xdns_hash_domain("[static]"))
        return "[static]";
    if (!tab || n <= 0)
        return NULL;
    size_t lo = 0;
    size_t hi = (size_t)n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (tab[mid].hash < hash)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < (size_t)n && tab[lo].hash == hash)
        return tab[lo].name;
    return NULL;
}

static int cmd_list_ips(void)
{
    int fd = bpf_open_map("xdns_ip_set");
    if (fd < 0) {
        perror("Failed to open xdns_ip_set map");
        return 1;
    }
    int tfd = bpf_open_map("xdns_ip_traffic");
    long ncpus = get_possible_cpus();

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    __u64 now_ns = (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;

    int nfd = bpf_open_map("xdns_ip_name");
    struct name_ent *names = NULL;
    int nnames = 0;
    load_name_table(&names, &nnames);

    printf("%-40s %-18s %-12s %-12s %-14s %-12s\n", "Website", "IP Address", "Expires In", "Connections", "Packets", "Bytes");
    printf("----------------------------------------------------------------------------------------------------------------\n");

    __u32 key = 0, next_key = 0;
    int has_first = 0;
    int count = 0;
    __u32 max_ip_entries = bpf_map_max_entries(fd, XDNS_DEFAULT_MAX_IPS);

    if (bpf_map_get_next_key(fd, NULL, &next_key) == 0) {
        has_first = 1;
        key = next_key;
    }

    for (__u32 iter = 0; has_first && iter < max_ip_entries; iter++) {
        __u64 expire_ts = 0;
        if (bpf_map_lookup(fd, &key, &expire_ts) == 0) {
            char ip_str[INET_ADDRSTRLEN];
            struct in_addr in;
            in.s_addr = key;
            inet_ntop(AF_INET, &in, ip_str, sizeof(ip_str));

            long long remaining_sec = 0;
            if (expire_ts > now_ns) {
                remaining_sec = (long long)((expire_ts - now_ns) / 1000000000ULL);
            }
            char expires_str[32];
            if (expire_ts == 0xFFFFFFFFFFFFFFFFULL || remaining_sec > 86400 * 365) {
                snprintf(expires_str, sizeof(expires_str), "permanent");
            } else {
                snprintf(expires_str, sizeof(expires_str), "%llds", remaining_sec);
            }
            struct xdns_ip_name nm;
            const char *website = "-";
            memset(&nm, 0, sizeof(nm));
            if (nfd >= 0 && bpf_map_lookup(nfd, &key, &nm) == 0 && nm.hash) {
                const char *found = lookup_name(names, nnames, nm.hash);
                if (found)
                    website = found;
            }
            __u64 packets = 0, bytes = 0, conns = 0;
            sum_ip_traffic(tfd, key, ncpus, &packets, &bytes, &conns);
            printf("%-40s %-18s %-12s %-12llu %-14llu %-12llu\n", website, ip_str, expires_str,
                   (unsigned long long)conns, (unsigned long long)packets,
                   (unsigned long long)bytes);
            count++;
        }

        if (bpf_map_get_next_key(fd, &key, &next_key) != 0)
            break;
        key = next_key;
    }

    int cfd = bpf_open_map("xdns_cidr_set");
    int cidr_count = 0;
    if (cfd >= 0) {
        struct xdns_cidr_key ckey, cnext;
        memset(&ckey, 0, sizeof(ckey));
        memset(&cnext, 0, sizeof(cnext));
        int chas = 0;
        __u32 max_cidr_entries = bpf_map_max_entries(cfd, XDNS_DEFAULT_MAX_CIDRS);

        if (bpf_map_get_next_key(cfd, NULL, &cnext) == 0) {
            chas = 1;
            ckey = cnext;
        }
        for (__u32 iter = 0; chas && iter < max_cidr_entries; iter++) {
            __u8 val = 0;
            if (bpf_map_lookup(cfd, &ckey, &val) == 0) {
                char ip_buf[INET_ADDRSTRLEN];
                char cidr_str[64];
                struct in_addr in;
                in.s_addr = ckey.addr;
                inet_ntop(AF_INET, &in, ip_buf, sizeof(ip_buf));
                snprintf(cidr_str, sizeof(cidr_str), "%s/%u", ip_buf, ckey.prefixlen);
                printf("%-40s %-18s %-12s %-12s %-14s %-12s\n",
                       "[cidr]", cidr_str, "permanent", "-", "-", "-");
                cidr_count++;
            }
            if (bpf_map_get_next_key(cfd, &ckey, &cnext) != 0)
                break;
            ckey = cnext;
        }
        close(cfd);
    }

    printf("Total active proxy IPs: %d (Static CIDRs: %d)\n", count, cidr_count);
    free(names);
    if (tfd >= 0)
        close(tfd);
    if (nfd >= 0)
        close(nfd);
    close(fd);
    return 0;
}

/* Bits/s from the same 4-second slots aw-bpf uses. */
static unsigned int session_rate_bps(const struct xdns_tcp_session_val *v, unsigned int now)
{
    const unsigned int slot = 4;
    unsigned int est = now / slot;
    unsigned long long prev = 0, cur = 0;
    unsigned int elapsed = now % slot;
    unsigned int remain = slot - elapsed;

    if (v->est_slot == est) {
        prev = v->prev_s_bytes;
        cur = v->cur_s_bytes;
    } else if (v->est_slot + 1 == est) {
        prev = v->cur_s_bytes;
        elapsed = 0;
        remain = slot;
    } else if (v->est_slot + 2 == est && elapsed < slot / 2) {
        prev = v->cur_s_bytes / 2;
        elapsed = 0;
        remain = slot;
    } else {
        return 0;
    }
    unsigned long long bps = (prev * remain + cur * elapsed) * 8ULL / (slot * slot);
    if (bps > UINT_MAX)
        return UINT_MAX;
    return (unsigned int)bps;
}

static int cmd_list_sessions(void)
{
    int fd = bpf_open_map("xdns_tcp_sessions");
    if (fd < 0) {
        perror("Failed to open xdns_tcp_sessions map");
        return 1;
    }

    int nfd = bpf_open_map("xdns_ip_name");
    struct name_ent *names = NULL;
    int nnames = 0;
    load_name_table(&names, &nnames);

    printf("%-32s %-24s %-24s %-10s %-16s %-12s\n",
           "Website", "Client Endpoint", "Original Target", "Last Seen", "Bytes", "Ratebps");
    printf("----------------------------------------------------------------------------------------------------------------\n");

    struct xdns_tcp_session_key key, next_key;
    memset(&key, 0, sizeof(key));
    memset(&next_key, 0, sizeof(next_key));

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    __u64 now_ns = (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;

    int count = 0;
    int has_first = 0;
    __u32 max_entries = bpf_map_max_entries(fd, XDNS_DEFAULT_MAX_SESSIONS);

    if (bpf_map_get_next_key(fd, NULL, &next_key) == 0) {
        has_first = 1;
        key = next_key;
    }

    for (__u32 iter = 0; has_first && iter < max_entries; iter++) {
        struct xdns_tcp_session_val val;
        if (bpf_map_lookup(fd, &key, &val) == 0) {
            char cip[INET_ADDRSTRLEN], tip[INET_ADDRSTRLEN];
            struct in_addr ca, ta;
            ca.s_addr = key.client_ip;
            ta.s_addr = val.orig_dst_ip;
            inet_ntop(AF_INET, &ca, cip, sizeof(cip));
            inet_ntop(AF_INET, &ta, tip, sizeof(tip));

            char cstr[32], tstr[32];
            snprintf(cstr, sizeof(cstr), "%s:%u", cip, ntohs(key.client_port));
            snprintf(tstr, sizeof(tstr), "%s:%u", tip, ntohs(val.orig_dst_port));

            const char *website = "-";
            struct xdns_ip_name nm;
            memset(&nm, 0, sizeof(nm));
            if (nfd >= 0 && bpf_map_lookup(nfd, &val.orig_dst_ip, &nm) == 0 && nm.hash) {
                const char *found = lookup_name(names, nnames, nm.hash);
                if (found)
                    website = found;
            }

            unsigned long long age_sec = (now_ns > val.timestamp) ? (now_ns - val.timestamp) / 1000000000ULL : 0;
            char agestr[16];
            snprintf(agestr, sizeof(agestr), "%llus", age_sec);
            unsigned int rate = session_rate_bps(&val, (unsigned int)ts.tv_sec);
            printf("%-32s %-24s %-24s %-10s %-16llu %-12u\n",
                   website, cstr, tstr, agestr, (unsigned long long)val.bytes, rate);
            count++;
        }

        if (bpf_map_get_next_key(fd, &key, &next_key) != 0)
            break;
        key = next_key;
    }

    free(names);
    if (nfd >= 0)
        close(nfd);
    close(fd);
    printf("----------------------------------------------------------------------------------------------------------------\n");
    printf("Total active TCP sessions: %d\n", count);
    return 0;
}

static int cmd_set_config(const char *dns_ep, const char *tcp_ep, int enabled, const char *udp_ep)
{
    struct xdns_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.enabled = (__u32)(enabled ? 1 : 0);

    if (xdns_parse_endpoint(dns_ep, 5353, &cfg.xkcp_dns_ip, &cfg.xkcp_dns_port) != 0) {
        fprintf(stderr, "Error: Invalid DNS endpoint '%s' (expected ipv4[:port])\n", dns_ep ? dns_ep : "");
        return 1;
    }

    if (xdns_parse_endpoint(tcp_ep, 12345, &cfg.xkcp_tcp_ip, &cfg.xkcp_tcp_port) != 0) {
        fprintf(stderr, "Error: Invalid TCP endpoint '%s' (expected ipv4[:port])\n", tcp_ep ? tcp_ep : "");
        return 1;
    }

    if (udp_ep && udp_ep[0] != '\0') {
        if (xdns_parse_endpoint(udp_ep, 12346, &cfg.xkcp_udp_ip, &cfg.xkcp_udp_port) != 0) {
            fprintf(stderr, "Error: Invalid UDP endpoint '%s' (expected ipv4[:port])\n", udp_ep);
            return 1;
        }
    }

    int fd = bpf_open_map("xdns_config_map");
    if (fd < 0) {
        perror("Failed to open xdns_config_map");
        return 1;
    }

    __u32 key = 0;
    if (bpf_map_update(fd, &key, &cfg, BPF_ANY) < 0) {
        perror("Failed to update config map");
        close(fd);
        return 1;
    }

    printf("Updated xdns-bpf runtime config:\n");
    printf("  DNS Target : %s\n", dns_ep);
    printf("  TCP Target : %s\n", tcp_ep);
    if (udp_ep && udp_ep[0] != '\0')
        printf("  UDP Target : %s\n", udp_ep);
    printf("  Enabled    : %s\n", cfg.enabled ? "Yes" : "No");
    close(fd);
    return 0;
}

static int ifname_ok(const char *s)
{
    if (!s || !s[0] || strlen(s) >= 16)
        return 0;
    for (const char *p = s; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.'))
            return 0;
    }
    return 1;
}

static void read_ifname(char *out, size_t outlen)
{
    snprintf(out, outlen, "br-lan");
    FILE *fp = popen("uci -q get xdns.global.ifname", "r");
    if (!fp)
        return;
    char buf[64];
    if (fgets(buf, sizeof(buf), fp)) {
        buf[strcspn(buf, "\r\n")] = '\0';
        if (ifname_ok(buf)) {
            size_t len = strlen(buf);
            if (len < outlen)
                memcpy(out, buf, len + 1);
        }
    }
    pclose(fp);
}

static int tc_has(const char *ifname, const char *dir, const char *needle)
{
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "tc filter show dev %s %s 2>/dev/null", ifname, dir);
    FILE *fp = popen(cmd, "r");
    if (!fp)
        return 0;
    char line[512];
    int hit = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, needle)) {
            hit = 1;
            break;
        }
    }
    pclose(fp);
    return hit;
}

/* xdns has no daemon. Running means both tc programs are attached. */
static int cmd_status(void)
{
    char ifname[16];
    read_ifname(ifname, sizeof(ifname));
    int ingress = tc_has(ifname, "ingress", "tc_xdns_ingress");
    int egress = tc_has(ifname, "egress", "tc_xdns_egress");
    printf("Interface : %s\n", ifname);
    printf("Ingress   : %s\n", ingress ? "attached" : "missing");
    printf("Egress    : %s\n", egress ? "attached" : "missing");
    printf("Running   : %s\n", (ingress && egress) ? "yes" : "no");
    return (ingress && egress) ? 0 : 1;
}

static int cmd_stats(void)
{
    int fd = bpf_open_map("xdns_stats_map");
    if (fd < 0) {
        perror("Failed to open xdns_stats_map");
        return 1;
    }

    long ncpus = get_possible_cpus();
    struct xdns_stats *stats_arr = calloc((size_t)ncpus, sizeof(struct xdns_stats));
    if (!stats_arr) {
        close(fd);
        return 1;
    }
    __u32 key = 0;

    if (bpf_map_lookup(fd, &key, stats_arr) < 0) {
        perror("Failed to lookup stats map");
        free(stats_arr);
        close(fd);
        return 1;
    }

    struct xdns_stats total;
    memset(&total, 0, sizeof(total));
    for (long i = 0; i < ncpus; i++) {
        total.dns_queries_proxied += stats_arr[i].dns_queries_proxied;
        total.dns_queries_passed += stats_arr[i].dns_queries_passed;
        total.dns_forward_failed += stats_arr[i].dns_forward_failed;
        total.dns_answers_learned += stats_arr[i].dns_answers_learned;
        total.tcp_connections += stats_arr[i].tcp_connections;
        total.tcp_packets += stats_arr[i].tcp_packets;
        total.tcp_bytes += stats_arr[i].tcp_bytes;
        total.udp_packets += stats_arr[i].udp_packets;
        total.udp_bytes += stats_arr[i].udp_bytes;
    }
    free(stats_arr);
    close(fd);

    printf("================ xdns-bpf Statistics ================\n");
    printf("  DNS Queries Proxied      : %llu\n", (unsigned long long)total.dns_queries_proxied);
    printf("  DNS Queries Passed       : %llu\n", (unsigned long long)total.dns_queries_passed);
    printf("  DNS Forward Failed       : %llu\n", (unsigned long long)total.dns_forward_failed);
    printf("  DNS A Records Learned    : %llu\n", (unsigned long long)total.dns_answers_learned);
    printf("  TCP Connections Steered  : %llu\n", (unsigned long long)total.tcp_connections);
    printf("  TCP Packets Steered      : %llu\n", (unsigned long long)total.tcp_packets);
    printf("  TCP Bytes Steered        : %llu\n", (unsigned long long)total.tcp_bytes);
    printf("  UDP Packets Steered      : %llu\n", (unsigned long long)total.udp_packets);
    printf("  UDP Bytes Steered        : %llu\n", (unsigned long long)total.udp_bytes);
    printf("======================================================\n");
    return 0;
}

static const char *get_default_bpf_obj(const char *user_path)
{
    if (user_path && user_path[0] != '\0')
        return user_path;
    if (access("build/xdns_bpf.o", F_OK) == 0)
        return "build/xdns_bpf.o";
    if (access("xdns_bpf.o", F_OK) == 0)
        return "xdns_bpf.o";
    if (access("/usr/lib/bpf/xdns_bpf.o", F_OK) == 0)
        return "/usr/lib/bpf/xdns_bpf.o";
    return "xdns_bpf.o";
}

static int run_exec(char *const argv[], int quiet)
{
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        if (quiet) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return -1;
}

static int ensure_dir(const char *path)
{
    if (mkdir(path, 0755) == 0 || errno == EEXIST)
        return 0;
    return -1;
}

static int ensure_bpf_pin_dirs(void)
{
    if (ensure_dir("/sys/fs/bpf") != 0 ||
        ensure_dir("/sys/fs/bpf/tc") != 0 ||
        ensure_dir(BPF_FS_TC_PATH) != 0)
        return -1;
    return 0;
}

static void cleanup_host_pins(int clean_maps)
{
    static const char *const prog_pins[] = {
        BPF_FS_HOST_PATH "/xdns_connect4",
        BPF_FS_HOST_PATH "/xdns_sendmsg4",
        BPF_FS_HOST_PATH "/xdns_sockops",
        BPF_FS_HOST_PATH "/xdns_getsockopt",
        BPF_FS_HOST_PATH "/tc_xdns_ingress",
        BPF_FS_HOST_PATH "/tc_xdns_egress",
    };
    static const char *const map_names[] = {
        "xdns_domains",
        "xdns_sessions",
        "xdns_tcp_sessions",
        "xdns_cookie_map",
        "xdns_ip_set",
        "xdns_cidr_set",
        "xdns_udp_5tuple",
        "xdns_udp_rev_map",
        "xdns_udp_port_seq",
        "xdns_config_map",
        "xdns_stats_map",
        "xdns_ip_traffic",
        "xdns_ip_name",
    };

    for (size_t i = 0; i < sizeof(prog_pins) / sizeof(prog_pins[0]); i++)
        unlink(prog_pins[i]);

    if (clean_maps) {
        char path[256];
        for (size_t i = 0; i < sizeof(map_names) / sizeof(map_names[0]); i++) {
            snprintf(path, sizeof(path), "%s/%s", BPF_FS_TC_PATH, map_names[i]);
            unlink(path);
            snprintf(path, sizeof(path), "%s/%s", BPF_FS_HOST_PATH, map_names[i]);
            unlink(path);
        }
    }
}

static void detach_cgroup_hooks(const char *cg)
{
    static const struct {
        const char *hook;
        const char *pin;
    } hooks[] = {
        { "connect4",   BPF_FS_HOST_PATH "/xdns_connect4" },
        { "sendmsg4",   BPF_FS_HOST_PATH "/xdns_sendmsg4" },
        { "sock_ops",   BPF_FS_HOST_PATH "/xdns_sockops" },
        { "getsockopt", BPF_FS_HOST_PATH "/xdns_getsockopt" },
    };

    for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++) {
        if (access(hooks[i].pin, F_OK) == 0) {
            char *const argv[] = {
                "bpftool", "cgroup", "detach", (char *)(uintptr_t)cg,
                (char *)(uintptr_t)hooks[i].hook, "pinned",
                (char *)(uintptr_t)hooks[i].pin, NULL
            };
            run_exec(argv, 1);
        }
    }
}

static int cmd_host_start(const char *user_obj, const char *user_cgroup)
{
    const char *obj = get_default_bpf_obj(user_obj);
    const char *cg = (user_cgroup && user_cgroup[0]) ? user_cgroup : "/sys/fs/cgroup";

    if (access(obj, F_OK) != 0) {
        fprintf(stderr, "Error: BPF object file '%s' not found\n", obj);
        return 1;
    }
    if (access(cg, F_OK) != 0) {
        fprintf(stderr, "Error: cgroup path '%s' does not exist\n", cg);
        return 1;
    }

    /* 1. Detach any previous cgroup hooks and clean stale program/map pins */
    detach_cgroup_hooks(cg);
    cleanup_host_pins(1);

    /* 2. Ensure pin directories exist */
    if (ensure_bpf_pin_dirs() != 0) {
        perror("Failed to prepare /sys/fs/bpf directories");
        return 1;
    }

    /* 3. Load all programs and pin maps into /sys/fs/bpf/tc/globals */
    char *const load_argv[] = {
        "bpftool", "prog", "loadall", (char *)(uintptr_t)obj,
        BPF_FS_HOST_PATH, "pinmaps", BPF_FS_TC_PATH, NULL
    };
    if (run_exec(load_argv, 0) != 0) {
        fprintf(stderr, "Error: Failed to load BPF object '%s'\n", obj);
        cleanup_host_pins(1);
        return 1;
    }

    /* 4. Attach cgroup programs and verify each attach succeeds */
    static const struct {
        const char *hook;
        const char *pin;
    } hooks[] = {
        { "connect4",   BPF_FS_HOST_PATH "/xdns_connect4" },
        { "sendmsg4",   BPF_FS_HOST_PATH "/xdns_sendmsg4" },
        { "sock_ops",   BPF_FS_HOST_PATH "/xdns_sockops" },
        { "getsockopt", BPF_FS_HOST_PATH "/xdns_getsockopt" },
    };

    for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++) {
        char *const attach_argv[] = {
            "bpftool", "cgroup", "attach", (char *)(uintptr_t)cg,
            (char *)(uintptr_t)hooks[i].hook, "pinned",
            (char *)(uintptr_t)hooks[i].pin, NULL
        };
        if (run_exec(attach_argv, 0) != 0) {
            fprintf(stderr, "Error: Failed to attach cgroup hook '%s' to '%s'\n",
                    hooks[i].hook, cg);
            detach_cgroup_hooks(cg);
            cleanup_host_pins(1);
            return 1;
        }
    }

    printf("xdns-bpf Host mode successfully attached to cgroup '%s'!\n", cg);
    return 0;
}

static int cmd_host_stop(const char *user_cgroup)
{
    const char *cg = (user_cgroup && user_cgroup[0]) ? user_cgroup : "/sys/fs/cgroup";

    /* 1. Detach programs from cgroup */
    detach_cgroup_hooks(cg);

    /* 2. Remove pinned host programs and pinned maps */
    cleanup_host_pins(1);

    printf("xdns-bpf Host mode stopped and detached from '%s'.\n", cg);
    return 0;
}

#ifndef XDNS_CTL_TESTING
int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    if ((strcmp(argv[1], "add-domain") == 0 || strcmp(argv[1], "add-proxy-domain") == 0) && argc >= 3) {
        return cmd_add_domain(argv[2], argc >= 4 ? argv[3] : NULL);
    } else if ((strcmp(argv[1], "del-domain") == 0 || strcmp(argv[1], "del-proxy-domain") == 0) && argc >= 3) {
        return cmd_del_domain(argv[2], argc >= 4 ? argv[3] : NULL);
    } else if (strcmp(argv[1], "add-ip") == 0 && argc >= 3) {
        return cmd_add_ip(argv[2], argc >= 4 ? argv[3] : NULL, argc >= 5 ? argv[4] : NULL);
    } else if (strcmp(argv[1], "del-ip") == 0 && argc >= 3) {
        return cmd_del_ip(argv[2], argc >= 4 ? argv[3] : NULL);
    } else if (strcmp(argv[1], "load-ips") == 0) {
        return cmd_load_ips(argc >= 3 ? argv[2] : NULL);
    } else if (strcmp(argv[1], "list-domains") == 0 || strcmp(argv[1], "list-whitelist") == 0) {
        return cmd_list_domains(argc >= 3 ? argv[2] : NULL);
    } else if ((strcmp(argv[1], "load-domains") == 0 || strcmp(argv[1], "load-whitelist") == 0) && argc >= 3) {
        return cmd_load_domains(argv[2]);
    } else if (strcmp(argv[1], "reload-domains") == 0) {
        return cmd_reload_domains(argc >= 3 ? argv[2] : NULL);
    } else if (strcmp(argv[1], "list-ips") == 0) {
        return cmd_list_ips();
    } else if (strcmp(argv[1], "clear-ips") == 0) {
        return cmd_clear_ips();
    } else if (strcmp(argv[1], "list-sessions") == 0) {
        return cmd_list_sessions();
    } else if (strcmp(argv[1], "set-config") == 0 && argc >= 4) {
        int enabled = (argc >= 5) ? atoi(argv[4]) : 1;
        const char *udp_ep = (argc >= 6) ? argv[5] : NULL;
        return cmd_set_config(argv[2], argv[3], enabled, udp_ep);
    } else if (strcmp(argv[1], "host-start") == 0) {
        return cmd_host_start(argc >= 3 ? argv[2] : NULL, argc >= 4 ? argv[3] : NULL);
    } else if (strcmp(argv[1], "host-stop") == 0) {
        return cmd_host_stop(argc >= 3 ? argv[2] : NULL);
    } else if (strcmp(argv[1], "status") == 0) {
        return cmd_status();
    } else if (strcmp(argv[1], "stats") == 0) {
        return cmd_stats();
    } else {
        print_usage(argv[0]);
        return 1;
    }
}
#endif /* XDNS_CTL_TESTING */
