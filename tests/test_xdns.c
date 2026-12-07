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

/* ---------- ABI Layout Static Assertions ---------- */
_Static_assert(XDNS_MAX_DNS_ANSWERS == 8, "XDNS_MAX_DNS_ANSWERS must be 8");
_Static_assert(sizeof(struct xdns_session_key) == 8, "xdns_session_key size");
_Static_assert(sizeof(struct xdns_session_val) == 24, "xdns_session_val size");
_Static_assert(offsetof(struct xdns_session_val, orig_dst_ip) == 0, "offset orig_dst_ip");
_Static_assert(offsetof(struct xdns_session_val, orig_dst_port) == 4, "offset orig_dst_port");
_Static_assert(offsetof(struct xdns_session_val, pad) == 6, "offset pad");
_Static_assert(offsetof(struct xdns_session_val, timestamp) == 8, "offset timestamp");
_Static_assert(offsetof(struct xdns_session_val, name_hash) == 16, "offset name_hash");

_Static_assert(sizeof(struct xdns_tcp_session_key) == 8, "xdns_tcp_session_key size");
_Static_assert(sizeof(struct xdns_tcp_session_val) == 48, "xdns_tcp_session_val size");
_Static_assert(offsetof(struct xdns_tcp_session_val, orig_dst_ip) == 0, "tcp orig_dst_ip");
_Static_assert(offsetof(struct xdns_tcp_session_val, orig_dst_port) == 4, "tcp orig_dst_port");
_Static_assert(offsetof(struct xdns_tcp_session_val, pad) == 6, "tcp pad");
_Static_assert(offsetof(struct xdns_tcp_session_val, timestamp) == 8, "tcp timestamp");
_Static_assert(offsetof(struct xdns_tcp_session_val, packets) == 16, "tcp packets");
_Static_assert(offsetof(struct xdns_tcp_session_val, bytes) == 24, "tcp bytes");
_Static_assert(offsetof(struct xdns_tcp_session_val, cur_s_bytes) == 32, "tcp cur_s_bytes");
_Static_assert(offsetof(struct xdns_tcp_session_val, prev_s_bytes) == 36, "tcp prev_s_bytes");
_Static_assert(offsetof(struct xdns_tcp_session_val, est_slot) == 40, "tcp est_slot");
_Static_assert(offsetof(struct xdns_tcp_session_val, reserved) == 44, "tcp reserved");

_Static_assert(sizeof(struct xdns_udp_5tuple_key) == 12, "xdns_udp_5tuple_key size");
_Static_assert(sizeof(struct xdns_udp_nat_val) == 24, "xdns_udp_nat_val size");
_Static_assert(sizeof(struct xdns_cidr_key) == 8, "xdns_cidr_key size");
_Static_assert(sizeof(struct xdns_cookie_val) == 8, "xdns_cookie_val size");

_Static_assert(sizeof(struct xdns_config) == 28, "xdns_config size");
_Static_assert(offsetof(struct xdns_config, xkcp_dns_ip) == 0, "cfg dns_ip");
_Static_assert(offsetof(struct xdns_config, xkcp_dns_port) == 4, "cfg dns_port");
_Static_assert(offsetof(struct xdns_config, dns_pad) == 6, "cfg dns_pad");
_Static_assert(offsetof(struct xdns_config, xkcp_tcp_ip) == 8, "cfg tcp_ip");
_Static_assert(offsetof(struct xdns_config, xkcp_tcp_port) == 12, "cfg tcp_port");
_Static_assert(offsetof(struct xdns_config, tcp_pad) == 14, "cfg tcp_pad");
_Static_assert(offsetof(struct xdns_config, enabled) == 16, "cfg enabled");
_Static_assert(offsetof(struct xdns_config, xkcp_udp_ip) == 20, "cfg udp_ip");
_Static_assert(offsetof(struct xdns_config, xkcp_udp_port) == 24, "cfg udp_port");
_Static_assert(offsetof(struct xdns_config, udp_pad) == 26, "cfg udp_pad");

_Static_assert(sizeof(struct xdns_stats) == 72, "xdns_stats size");
_Static_assert(sizeof(struct xdns_ip_traffic) == 24, "xdns_ip_traffic size");
_Static_assert(sizeof(struct xdns_ip_name) == 8, "xdns_ip_name size");

/* ---------- Realloc hook for testing OOM capacity invariance ---------- */
static void *real_realloc(void *ptr, size_t size)
{
    return realloc(ptr, size);
}

static int g_fail_realloc = 0;

static void *test_realloc(void *ptr, size_t size)
{
    if (g_fail_realloc)
        return NULL;
    return real_realloc(ptr, size);
}

#define realloc test_realloc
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

/* ---------- In-Memory Mock BPF Map Engine ---------- */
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

#define MAX_MOCK_FDS 64
static enum mock_map_id g_fd_map[MAX_MOCK_FDS];

static char g_opened_paths[16][256];
static int g_opened_path_count = 0;
static int g_tc_globals_available = 1;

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

#define MOCK_CAP 256
static struct mock_dom_ent g_dom_map[MOCK_CAP];
static int g_dom_delete_calls = 0;
static int g_min_active_domains_seen = 0;
static struct mock_ip_ent g_ip_map[MOCK_CAP];
static struct mock_cidr_ent g_cidr_map[MOCK_CAP];
static struct xdns_config g_cfg_map;
static int g_cfg_written = 0;
static __u32 g_fake_max_entries_override = 0;
static int g_infinite_get_next_key = 0;

static int mock_active_domains_count(void)
{
    int cnt = 0;
    for (int i = 0; i < MOCK_CAP; i++)
        if (g_dom_map[i].used)
            cnt++;
    return cnt;
}

static void mock_reset(void)
{
    memset(g_fd_map, 0, sizeof(g_fd_map));
    memset(g_opened_paths, 0, sizeof(g_opened_paths));
    g_opened_path_count = 0;
    g_tc_globals_available = 1;
    memset(g_dom_map, 0, sizeof(g_dom_map));
    g_dom_delete_calls = 0;
    g_min_active_domains_seen = 0;
    memset(g_ip_map, 0, sizeof(g_ip_map));
    memset(g_cidr_map, 0, sizeof(g_cidr_map));
    memset(&g_cfg_map, 0, sizeof(g_cfg_map));
    g_cfg_written = 0;
    g_fake_max_entries_override = 0;
    g_infinite_get_next_key = 0;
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
        if (g_opened_path_count < 16) {
            snprintf(g_opened_paths[g_opened_path_count++], 256, "%s", p);
        }
        if (strncmp(p, "/sys/fs/bpf/tc/globals/", 23) == 0 && !g_tc_globals_available) {
            errno = ENOENT;
            return -1;
        }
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

    int fd = (int)attr->map_fd;
    if (cmd == BPF_OBJ_GET_INFO_BY_FD) {
        fd = (int)attr->info.bpf_fd;
        if (fd < 0 || fd >= MAX_MOCK_FDS || g_fd_map[fd] == MAP_NONE) {
            errno = EBADF;
            return -1;
        }
        struct bpf_map_info *info = (struct bpf_map_info *)(uintptr_t)attr->info.info;
        memset(info, 0, sizeof(*info));
        if (g_fake_max_entries_override > 0) {
            info->max_entries = g_fake_max_entries_override;
        } else if (g_fd_map[fd] == MAP_CIDR_SET) {
            info->max_entries = 512;
        } else if (g_fd_map[fd] == MAP_IP_SET) {
            info->max_entries = 32768;
        } else {
            info->max_entries = 1024;
        }
        return 0;
    }

    if (fd < 0 || fd >= MAX_MOCK_FDS || g_fd_map[fd] == MAP_NONE) {
        errno = EBADF;
        return -1;
    }
    enum mock_map_id mid = g_fd_map[fd];

    if (mid == MAP_CONFIG) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            const struct xdns_config *v = (const struct xdns_config *)(uintptr_t)attr->value;
            g_cfg_map = *v;
            g_cfg_written = 1;
            return 0;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            struct xdns_config *v = (struct xdns_config *)(uintptr_t)attr->value;
            *v = g_cfg_map;
            return 0;
        }
    }

    if (mid == MAP_STATS) {
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            long ncpus = get_possible_cpus();
            struct xdns_stats *arr = (struct xdns_stats *)(uintptr_t)attr->value;
            for (long i = 0; i < ncpus; i++) {
                memset(&arr[i], 0, sizeof(arr[i]));
                arr[i].dns_queries_proxied = 10;
                arr[i].dns_answers_learned = 5;
                arr[i].tcp_connections = 2;
            }
            return 0;
        }
    }

    if (mid == MAP_TCP_SESSIONS) {
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            if (g_infinite_get_next_key) {
                struct xdns_tcp_session_key *nk = (struct xdns_tcp_session_key *)(uintptr_t)attr->next_key;
                nk->client_ip = htonl(0xC0A8080AU);
                nk->client_port = htons(54321);
                nk->pad = 0;
                return 0;
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            struct xdns_tcp_session_val *v = (struct xdns_tcp_session_val *)(uintptr_t)attr->value;
            memset(v, 0, sizeof(*v));
            v->orig_dst_ip = htonl(0x01010101U);
            v->orig_dst_port = htons(443);
            v->bytes = 1024;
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
            if (g_infinite_get_next_key) {
                *(__u32 *)(uintptr_t)attr->next_key = htonl(0x01010101U);
                return 0;
            }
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

/* ---------- Helper to encode DNS wire QNAME ---------- */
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

/* ---------- Test 1: QNAME hashing & suffix matching ---------- */
static void test_qname_hashing(void)
{
    unsigned char pkt[512];
    __u64 h_full = 0, h_sub3 = 0, h_sub2 = 0, h_sub1 = 0;
    __u32 qtype_off = 0;

    /* 1. Digits & hyphens: gvt1.com, 1e100.net, x-ai.com */
    const char *exact_cases[] = { "gvt1.com", "1e100.net", "x-ai.com", "S3-US-West-2.AmazonAWS.COM" };
    const char *exact_lower[] = { "gvt1.com", "1e100.net", "x-ai.com", "s3-us-west-2.amazonaws.com" };
    for (size_t i = 0; i < sizeof(exact_cases) / sizeof(exact_cases[0]); i++) {
        memset(pkt, 0, sizeof(pkt));
        size_t wlen = encode_wire_name(exact_cases[i], pkt + 12, sizeof(pkt) - 12);
        assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                       &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
        assert(h_full == xdns_hash_domain(exact_lower[i]));
        assert(qtype_off == 12 + wlen);
    }

    /* 2. 2-label & 3-label suffix slots: www.google.com.hk & a.b.bbc.co.uk */
    memset(pkt, 0, sizeof(pkt));
    size_t wlen = encode_wire_name("www.google.com.hk", pkt + 12, sizeof(pkt) - 12);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
    assert(h_full == xdns_hash_domain("www.google.com.hk"));
    assert(h_sub3 == xdns_hash_domain("google.com.hk"));
    assert(h_sub2 == xdns_hash_domain("com.hk"));
    assert(h_sub1 == xdns_hash_domain("hk"));

    memset(pkt, 0, sizeof(pkt));
    wlen = encode_wire_name("a.b.bbc.co.uk", pkt + 12, sizeof(pkt) - 12);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
    assert(h_full == xdns_hash_domain("a.b.bbc.co.uk"));
    assert(h_sub3 == xdns_hash_domain("bbc.co.uk"));
    assert(h_sub2 == xdns_hash_domain("co.uk"));
    assert(h_sub1 == xdns_hash_domain("uk"));

    /* 3. Long QNAME > 64 bytes (e.g. 95-byte wire QNAME under 128B limit) */
    const char *long_dom =
        "very-long-cdn-edge-node-0123456789.sub1234567890.raw.githubusercontent.com";
    memset(pkt, 0, sizeof(pkt));
    wlen = encode_wire_name(long_dom, pkt + 12, sizeof(pkt) - 12);
    assert(wlen > 64 && wlen < 128);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
    assert(h_full == xdns_hash_domain(long_dom));
    assert(h_sub2 == xdns_hash_domain("githubusercontent.com"));
    assert(h_sub3 == xdns_hash_domain("raw.githubusercontent.com"));

    /* 4. Exact 128-byte wire QNAME boundary & >128 rejection */
    /* Construct 60 + 1 + 52 + 1 + 12 + 1 + 1 = 128 wire bytes */
    char max_dom[200];
    memset(max_dom, 'a', 60);
    max_dom[60] = '.';
    memset(max_dom + 61, 'b', 52);
    max_dom[113] = '.';
    memcpy(max_dom + 114, "example.com", 12); /* includes NUL -> len 11 */
    wlen = encode_wire_name(max_dom, pkt + 12, sizeof(pkt) - 12);
    assert(wlen == 127);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
    assert(h_sub2 == xdns_hash_domain("example.com"));

    /* 128 bytes wire (NUL at index 127) */
    max_dom[114] = 'x';
    memcpy(max_dom + 114, "xexample.com", 13);
    wlen = encode_wire_name(max_dom, pkt + 12, sizeof(pkt) - 12);
    assert(wlen == 128);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);

    /* 129 bytes wire exceeds 128B scan cap -> returns 0 safely */
    memcpy(max_dom + 114, "xxexample.com", 14);
    wlen = encode_wire_name(max_dom, pkt + 12, sizeof(pkt) - 12);
    assert(wlen == 129);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    /* 5. Malformed QNAME cases */
    unsigned char bad_root[16] = { 0 };
    assert(xdns_parse_qname_hashes(bad_root, bad_root + 16, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    unsigned char bad_ptr[16] = { 0 };
    bad_ptr[12] = 0xC0;
    bad_ptr[13] = 0x0C;
    assert(xdns_parse_qname_hashes(bad_ptr, bad_ptr + 16, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    unsigned char bad_len[80] = { 0 };
    bad_len[12] = 64;
    assert(xdns_parse_qname_hashes(bad_len, bad_len + 80, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    unsigned char bad_nul[20] = { 0 };
    bad_nul[12] = 3;
    bad_nul[13] = 'a';
    bad_nul[14] = 0; /* premature NUL inside label */
    bad_nul[15] = 'c';
    bad_nul[16] = 0;
    assert(xdns_parse_qname_hashes(bad_nul, bad_nul + 20, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    /* 6. Negative lookalike-domain suffix isolation (github.com must NOT match raw.githubusercontent.com) */
    __u64 gh_hash = xdns_hash_domain("github.com");
    const char *non_github[] = {
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "mygithub.com",
        "evil-github.com",
    };
    for (size_t i = 0; i < sizeof(non_github) / sizeof(non_github[0]); i++) {
        memset(pkt, 0, sizeof(pkt));
        wlen = encode_wire_name(non_github[i], pkt + 12, sizeof(pkt) - 12);
        assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                       &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
        assert(h_full != gh_hash);
        assert(h_sub3 != gh_hash);
        assert(h_sub2 != gh_hash);
        assert(h_sub1 != gh_hash);
    }

    printf("[PASS] test_qname_hashing\n");
}

/* ---------- Test 2: DNS Answer parsing (rdlen=128, uncompressed NAME, 8 answers, bogon filter) ---------- */
static void test_dns_answer_parsing(void)
{
    unsigned char pkt[1400];
    memset(pkt, 0, sizeof(pkt));

    /* DNS header at offset 42 (after simulated eth14 + ip20 + udp8) */
    __u32 dns_off = 42;
    size_t off = dns_off + 12;

    /* Question QNAME > 40 bytes (tests removal of 40-byte cap) */
    const char *qname_str = "sub01.sub02.sub03.sub04.long-domain-name-example.org";
    off += encode_wire_name(qname_str, pkt + off, sizeof(pkt) - off);
    assert(off - (dns_off + 12) > 40);
    pkt[off++] = 0x00; pkt[off++] = 0x01; /* QTYPE A */
    pkt[off++] = 0x00; pkt[off++] = 0x01; /* QCLASS IN */

    /* Answer 1: rdlen == 128 TXT record containing a decoy A-like sequence for 9.9.9.9 */
    unsigned char decoy[128];
    memset(decoy, 'A', sizeof(decoy));
    decoy[0] = 0xC0; decoy[1] = 0x0C;
    decoy[2] = 0x00; decoy[3] = 0x01;
    decoy[4] = 0x00; decoy[5] = 0x01;
    decoy[10] = 0x00; decoy[11] = 0x04;
    decoy[12] = 9; decoy[13] = 9; decoy[14] = 9; decoy[15] = 9;
    unsigned char ptr_name[2] = { 0xC0, 0x0C };
    off = append_rr(pkt, off, ptr_name, 2, 16, 1, 300, decoy, 128);

    /* Answer 2: uncompressed Answer NAME + rdlen == 255 HTTPS/TXT record */
    unsigned char uncomp_name[64];
    size_t uncomp_len = encode_wire_name("cdn.example.org", uncomp_name, sizeof(uncomp_name));
    unsigned char long_rdata[255];
    memset(long_rdata, 'B', sizeof(long_rdata));
    off = append_rr(pkt, off, uncomp_name, uncomp_len, 65, 1, 300, long_rdata, 255);

    /* Answer 3..7: 5 CNAMEs (mixed labels + compression pointer) */
    unsigned char mixed_name[32];
    mixed_name[0] = 3; memcpy(mixed_name + 1, "cdn", 3);
    mixed_name[4] = 0xC0; mixed_name[5] = 0x0C;
    unsigned char cname_rdata[4] = { 0x01, 'a', 0x00 };
    for (int i = 0; i < 5; i++) {
        off = append_rr(pkt, off, mixed_name, 6, 5, 1, 120, cname_rdata, 3);
    }

    /* Answer 8 (index 7, tests XDNS_MAX_DNS_ANSWERS == 8): real A record 1.2.3.4 */
    unsigned char real_ip[4] = { 1, 2, 3, 4 };
    off = append_rr(pkt, off, uncomp_name, uncomp_len, 1, 1, 600, real_ip, 4);

    __u32 cur = 0;
    assert(xdns_dns_answers_start(pkt, pkt + off, dns_off, 1, &cur) == 1);

    __u32 learned_ips[XDNS_MAX_DNS_ANSWERS];
    int nlearned = 0;
    for (int a = 0; a < XDNS_MAX_DNS_ANSWERS; a++) {
        __u16 atype = 0, rdlen = 0;
        __u32 attl = 0, ans_ip = 0;
        assert(xdns_next_answer_rr(pkt, pkt + off, &cur, &atype, &attl, &rdlen, &ans_ip) == 1);
        if (atype == 1 && rdlen == 4) {
            learned_ips[nlearned++] = ans_ip;
        }
    }
    assert(cur == off);
    assert(nlearned == 1);
    assert(learned_ips[0] == htonl(0x01020304U));

    /* Test rdlen == 256 rejects cleanly */
    unsigned char big_pkt[512];
    memset(big_pkt, 0, sizeof(big_pkt));
    size_t boff = dns_off + 12;
    boff += encode_wire_name("a.com", big_pkt + boff, sizeof(big_pkt) - boff);
    big_pkt[boff++] = 0; big_pkt[boff++] = 1;
    big_pkt[boff++] = 0; big_pkt[boff++] = 1;
    unsigned char dummy256[256];
    memset(dummy256, 0, sizeof(dummy256));
    boff = append_rr(big_pkt, boff, ptr_name, 2, 16, 1, 60, dummy256, 256);
    cur = 0;
    assert(xdns_dns_answers_start(big_pkt, big_pkt + boff, dns_off, 1, &cur) == 1);
    __u16 atype = 0, rdlen = 0;
    __u32 attl = 0, ans_ip = 0;
    assert(xdns_next_answer_rr(big_pkt, big_pkt + boff, &cur, &atype, &attl, &rdlen, &ans_ip) == 0);

    /* Test bogon/self IP filter */
    struct xdns_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.xkcp_dns_ip = htonl(0x64400001U); /* 100.64.0.1 */
    cfg.xkcp_tcp_ip = htonl(0x64400002U); /* 100.64.0.2 */
    cfg.xkcp_udp_ip = htonl(0x64400003U); /* 100.64.0.3 */

    assert(xdns_is_bogon_or_self_ipv4(htonl(0x00000000U), &cfg) == 1); /* 0.0.0.0 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x00010203U), &cfg) == 1); /* 0.1.2.3 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x0A000001U), &cfg) == 1); /* 10.0.0.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x64400102U), &cfg) == 1); /* 100.64.1.2 (CGNAT) */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x647FFFFEU), &cfg) == 1); /* 100.127.255.254 (CGNAT end) */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x64800001U), &cfg) == 0); /* 100.128.0.1 (public) */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x7F000001U), &cfg) == 1); /* 127.0.0.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xA9FE0101U), &cfg) == 1); /* 169.254.1.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xAC100001U), &cfg) == 1); /* 172.16.0.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xC0A80101U), &cfg) == 1); /* 192.168.1.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xE00000FB),  &cfg) == 1); /* 224.0.0.251 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xFFFFFFFFU), &cfg) == 1); /* 255.255.255.255 */
    assert(xdns_is_bogon_or_self_ipv4(cfg.xkcp_dns_ip, &cfg) == 1);
    assert(xdns_is_bogon_or_self_ipv4(cfg.xkcp_tcp_ip, &cfg) == 1);
    assert(xdns_is_bogon_or_self_ipv4(cfg.xkcp_udp_ip, &cfg) == 1);
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x01010101U), &cfg) == 0); /* 1.1.1.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x08080808U), &cfg) == 0); /* 8.8.8.8 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x8C527104U), &cfg) == 0); /* 140.82.113.4 */

    /* Static CIDR filter: RFC1918 subnets allowed unless equal to local proxy self-IP */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0x0A080001U), &cfg) == 0); /* 10.8.0.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xAC100001U), &cfg) == 0); /* 172.16.0.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xC0A80101U), &cfg) == 0); /* 192.168.1.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0x7F000001U), &cfg) == 1); /* 127.0.0.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0x00000001U), &cfg) == 1); /* 0.0.0.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xA9FE0101U), &cfg) == 1); /* 169.254.1.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xE00000FB),  &cfg) == 1); /* 224.0.0.251 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xFFFFFFFFU), &cfg) == 1); /* 255.255.255.255 */
    assert(xdns_is_unroutable_or_self_ipv4(cfg.xkcp_dns_ip, &cfg) == 1);
    assert(xdns_is_unroutable_or_self_ipv4(cfg.xkcp_tcp_ip, &cfg) == 1);
    assert(xdns_is_unroutable_or_self_ipv4(cfg.xkcp_udp_ip, &cfg) == 1);

    struct xdns_config lan_proxy_cfg = cfg;
    lan_proxy_cfg.xkcp_tcp_ip = htonl(0xC0A80101U); /* 192.168.1.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xC0A80101U), &lan_proxy_cfg) == 1);
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xC0A80102U), &lan_proxy_cfg) == 0);
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0x64400102U), &cfg) == 0); /* 100.64.1.2 allowed for static */

    /* Single-IP xdns_ip_set gate: permanent static entries allow RFC1918/CGNAT; dynamic TTL entries do not */
    assert(xdns_allow_ip_set_entry(htonl(0x0A080005U), 0xFFFFFFFFFFFFFFFFULL, 1000ULL, &cfg) == 1);
    assert(xdns_allow_ip_set_entry(htonl(0x64400102U), 0xFFFFFFFFFFFFFFFFULL, 1000ULL, &cfg) == 1);
    assert(xdns_allow_ip_set_entry(htonl(0x0A080005U), 5000ULL, 1000ULL, &cfg) == 0);
    assert(xdns_allow_ip_set_entry(htonl(0x64400102U), 5000ULL, 1000ULL, &cfg) == 0);
    assert(xdns_allow_ip_set_entry(htonl(0x08080808U), 5000ULL, 1000ULL, &cfg) == 1);
    assert(xdns_allow_ip_set_entry(htonl(0x08080808U), 5000ULL, 5000ULL, &cfg) == 0);
    assert(xdns_allow_ip_set_entry(htonl(0x7F000001U), 0xFFFFFFFFFFFFFFFFULL, 1000ULL, &cfg) == 0);
    assert(xdns_allow_ip_set_entry(cfg.xkcp_tcp_ip, 0xFFFFFFFFFFFFFFFFULL, 1000ULL, &cfg) == 0);

    printf("[PASS] test_dns_answer_parsing\n");
}

/* ---------- Test 3: CIDR parsing, masking, add/del/load/list, set-config ---------- */
static void test_cidr_and_ctl_commands(void)
{
    mock_reset();

    /* CIDR parsing & host-bit masking (including /0 and /32 without shift UB) */
    struct xdns_cidr_key ck;
    char can[64];
    assert(xdns_parse_cidr("1.1.1.5/24", &ck, can, sizeof(can)) == 0);
    assert(ck.prefixlen == 24);
    assert(ck.addr == htonl(0x01010100U));
    assert(strcmp(can, "1.1.1.0/24") == 0);

    assert(xdns_parse_cidr("192.168.1.200/25", &ck, can, sizeof(can)) == 0);
    assert(ck.prefixlen == 25);
    assert(ck.addr == htonl(0xC0A80180U));
    assert(strcmp(can, "192.168.1.128/25") == 0);

    assert(xdns_parse_cidr("10.20.30.40/0", &ck, can, sizeof(can)) == 0);
    assert(ck.prefixlen == 0 && ck.addr == 0);
    assert(strcmp(can, "0.0.0.0/0") == 0);

    assert(xdns_parse_cidr("8.8.8.8/32", &ck, can, sizeof(can)) == 0);
    assert(ck.prefixlen == 32 && ck.addr == htonl(0x08080808U));
    assert(strcmp(can, "8.8.8.8/32") == 0);

    assert(xdns_parse_cidr("1.1.1.1/33", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("1.1.1.1/-1", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("1.1.1.1/", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("1.1.1.1/24x", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("999.1.1.1/24", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("/24", &ck, can, sizeof(can)) != 0);

    /* bpf_open_map prefers /sys/fs/bpf/tc/globals first */
    g_tc_globals_available = 1;
    int fd = bpf_open_map("xdns_ip_set");
    assert(fd >= 0);
    close(fd);
    assert(g_opened_path_count == 1);
    assert(strcmp(g_opened_paths[0], "/sys/fs/bpf/tc/globals/xdns_ip_set") == 0);

    g_opened_path_count = 0;
    g_tc_globals_available = 0;
    fd = bpf_open_map("xdns_ip_set");
    assert(fd >= 0);
    close(fd);
    assert(g_opened_path_count == 2);
    assert(strcmp(g_opened_paths[0], "/sys/fs/bpf/tc/globals/xdns_ip_set") == 0);
    assert(strcmp(g_opened_paths[1], "/sys/fs/bpf/xdns_ip_set") == 0);
    g_tc_globals_available = 1;

    /* Temp static_ips file for add-ip / del-ip / load-ips / list-ips / clear-ips */
    char tmp_ips[] = "/tmp/xdns_test_ips_XXXXXX";
    int tfd = mkstemp(tmp_ips);
    assert(tfd >= 0);
    close(tfd);

    /* add-ip with unmasked host bits 1.1.1.5/24 -> stores 1.1.1.0/24 in kernel & file */
    assert(cmd_add_ip("1.1.1.5/24", NULL, tmp_ips) == 0);
    assert(g_cidr_map[0].used == 1);
    assert(g_cidr_map[0].key.prefixlen == 24);
    assert(g_cidr_map[0].key.addr == htonl(0x01010100U));

    /* Adding duplicate 1.1.1.99/24 should not duplicate line in file */
    assert(cmd_add_ip("1.1.1.99/24", "0", tmp_ips) == 0);
    assert(cmd_add_ip("8.8.8.8", NULL, tmp_ips) == 0);

    FILE *fp = fopen(tmp_ips, "r");
    assert(fp != NULL);
    char lines[8][64];
    int nlines = 0;
    while (nlines < 8 && fgets(lines[nlines], sizeof(lines[nlines]), fp))
        nlines++;
    fclose(fp);
    assert(nlines == 2);
    assert(strcmp(lines[0], "1.1.1.0/24\n") == 0);
    assert(strcmp(lines[1], "8.8.8.8\n") == 0);

    /* cmd_list_ips should include both IP and CIDR without crashing */
    assert(cmd_list_ips() == 0);

    /* cmd_del_ip with CIDR removes kernel entry and file line */
    assert(cmd_del_ip("1.1.1.0/24", tmp_ips) == 0);
    int active_cidrs = 0;
    for (int i = 0; i < MOCK_CAP; i++)
        if (g_cidr_map[i].used) active_cidrs++;
    assert(active_cidrs == 0);

    /* Test default CIDR persistence when file == NULL (using an isolated temp CWD) */
    if (access("/etc/xdns/static_ips.txt", F_OK) != 0 && access("/etc/xdns", W_OK) != 0) {
        char old_cwd[PATH_MAX];
        assert(getcwd(old_cwd, sizeof(old_cwd)) != NULL);
        char tmp_dir[] = "/tmp/xdns_test_dir_XXXXXX";
        assert(mkdtemp(tmp_dir) != NULL);
        assert(chdir(tmp_dir) == 0);
        assert(cmd_add_ip("9.9.9.5/24", NULL, NULL) == 0);
        fp = fopen("static_ips.txt", "r");
        assert(fp != NULL);
        char buf[64] = {0};
        assert(fgets(buf, sizeof(buf), fp) != NULL);
        assert(strcmp(buf, "9.9.9.0/24\n") == 0);
        fclose(fp);
        unlink("static_ips.txt");
        assert(chdir(old_cwd) == 0);
        rmdir(tmp_dir);
    }

    /* Reset kernel and rewrite tmp_ips cleanly for load-ips test */
    mock_reset();
    fp = fopen(tmp_ips, "w");
    assert(fp != NULL);
    fprintf(fp, "# test static ips\n9.9.9.5/24\n1.0.0.1\n");
    fclose(fp);

    /* Pre-seed stale static IP 2.2.2.2 and stale CIDR 3.3.3.0/24 in kernel */
    g_ip_map[0].used = 1;
    g_ip_map[0].key = htonl(0x02020202U);
    g_ip_map[0].expire_ts = 0xFFFFFFFFFFFFFFFFULL;
    g_ip_map[1].used = 1;
    g_ip_map[1].key = htonl(0x04040404U);
    g_ip_map[1].expire_ts = 12345ULL; /* dynamic learned IP: must survive load-ips */
    g_cidr_map[0].used = 1;
    g_cidr_map[0].key.prefixlen = 24;
    g_cidr_map[0].key.addr = htonl(0x03030300U);

    assert(cmd_load_ips(tmp_ips) == 0);

    /* Verify 2.2.2.2 removed, 4.4.4.4 kept, 1.0.0.1 added, 3.3.3.0/24 removed, 9.9.9.0/24 added */
    int found_stale_ip = 0, found_dyn_ip = 0, found_new_ip = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_ip_map[i].used) continue;
        if (g_ip_map[i].key == htonl(0x02020202U)) found_stale_ip = 1;
        if (g_ip_map[i].key == htonl(0x04040404U)) found_dyn_ip = 1;
        if (g_ip_map[i].key == htonl(0x01000001U)) found_new_ip = 1;
    }
    assert(!found_stale_ip && found_dyn_ip && found_new_ip);

    int found_stale_cidr = 0, found_new_cidr = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_cidr_map[i].used) continue;
        if (g_cidr_map[i].key.addr == htonl(0x03030300U)) found_stale_cidr = 1;
        if (g_cidr_map[i].key.addr == htonl(0x09090900U) && g_cidr_map[i].key.prefixlen == 24)
            found_new_cidr = 1;
    }
    assert(!found_stale_cidr && found_new_cidr);

    /* cmd_clear_ips removes dynamic 4.4.4.4, keeps static 1.0.0.1 */
    assert(cmd_clear_ips() == 0);
    found_dyn_ip = 0;
    found_new_ip = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_ip_map[i].used) continue;
        if (g_ip_map[i].key == htonl(0x04040404U)) found_dyn_ip = 1;
        if (g_ip_map[i].key == htonl(0x01000001U)) found_new_ip = 1;
    }
    assert(!found_dyn_ip && found_new_ip);

    /* set-config validation */
    assert(cmd_set_config("not_an_ip:5353", "127.0.0.1:12345", 1, NULL) == 1);
    assert(g_cfg_written == 0);
    assert(cmd_set_config("127.0.0.1:5353", "999.999.1.1:12345", 1, NULL) == 1);
    assert(g_cfg_written == 0);
    assert(cmd_set_config("127.0.0.1:0", "127.0.0.1:12345", 1, NULL) == 1);
    assert(cmd_set_config("127.0.0.1:5353", "127.0.0.1:70000", 1, NULL) == 1);
    assert(cmd_set_config("127.0.0.1:5353", "127.0.0.1:12345", 1, "bad_udp:12346") == 1);
    assert(g_cfg_written == 0);

    assert(cmd_set_config("127.0.0.1:5353", "192.168.8.1:12345", 1, "192.168.8.1:12346") == 0);
    assert(g_cfg_written == 1);
    assert(g_cfg_map.xkcp_dns_ip == htonl(0x7F000001U));
    assert(g_cfg_map.xkcp_dns_port == htons(5353));
    assert(g_cfg_map.xkcp_tcp_ip == htonl(0xC0A80801U));
    assert(g_cfg_map.xkcp_tcp_port == htons(12345));
    assert(g_cfg_map.xkcp_udp_ip == htonl(0xC0A80801U));
    assert(g_cfg_map.xkcp_udp_port == htons(12346));
    assert(g_cfg_map.enabled == 1);

    unlink(tmp_ips);
    printf("[PASS] test_cidr_and_ctl_commands\n");
}

/* ---------- Test 4: realloc capacity invariance, PERCPU parser, get_next_key cap ---------- */
static void test_realloc_percpu_and_loop_cap(void)
{
    mock_reset();

    /* 1. xdns_grow_array keeps cap unchanged when realloc fails */
    size_t cap = 4;
    __u32 *arr = malloc(cap * sizeof(__u32));
    assert(arr != NULL);
    for (size_t i = 0; i < cap; i++)
        arr[i] = (__u32)(i + 1);

    g_fail_realloc = 1;
    assert(xdns_grow_array((void **)&arr, &cap, sizeof(__u32)) == -1);
    assert(cap == 4); /* MUST NOT double to 8 on realloc failure */
    for (size_t i = 0; i < cap; i++)
        assert(arr[i] == (__u32)(i + 1));

    g_fail_realloc = 0;
    assert(xdns_grow_array((void **)&arr, &cap, sizeof(__u32)) == 0);
    assert(cap == 8);
    for (size_t i = 0; i < 4; i++)
        assert(arr[i] == (__u32)(i + 1));
    free(arr);

    /* Overflow check */
    size_t huge_cap = SIZE_MAX / sizeof(__u32);
    void *dummy = NULL;
    assert(xdns_grow_array(&dummy, &huge_cap, sizeof(__u32)) == -1);
    assert(huge_cap == SIZE_MAX / sizeof(__u32));

    /* 2. PERCPU possible CPU parser */
    assert(xdns_parse_cpu_possible("0\n") == 1);
    assert(xdns_parse_cpu_possible("0-3\n") == 4);
    assert(xdns_parse_cpu_possible("0-7\n") == 8);
    assert(xdns_parse_cpu_possible("0-3,8-11\n") == 8);
    assert(xdns_parse_cpu_possible("0,2,4-7") == 6);
    assert(xdns_parse_cpu_possible("0-63") == 64);
    assert(xdns_parse_cpu_possible("") == 0);
    assert(xdns_parse_cpu_possible(NULL) == 0);
    assert(xdns_parse_cpu_possible("3-1") == 0);
    assert(xdns_parse_cpu_possible("0-") == 0);
    assert(xdns_parse_cpu_possible("0,") == 0);
    assert(xdns_parse_cpu_possible("abc") == 0);
    assert(get_possible_cpus() >= 1);

    /* 3. get_next_key infinite-loop cap via max_entries */
    g_fake_max_entries_override = 32;
    g_infinite_get_next_key = 1;
    g_ip_map[0].used = 1;
    g_ip_map[0].key = htonl(0x01010101U);
    g_ip_map[0].expire_ts = 100ULL;
    /* Without the max_entries cap, cmd_clear_ips / cmd_list_ips / cmd_list_sessions would hang forever */
    assert(cmd_clear_ips() == 0);
    assert(cmd_list_ips() == 0);
    assert(cmd_list_sessions() == 0);

    /* 4. cmd_stats PERCPU lookup writes all get_possible_cpus() slots safely */
    assert(cmd_stats() == 0);

    /* 5. cmd_host_start safely fails when obj missing (no host /sys/fs/bpf touched) */
    assert(cmd_host_start("/nonexistent/xdns_bpf.o", "/tmp") == 1);

    /* 6. End-to-end OOM realloc failure inside cmd_load_ips (>64 entries) & cmd_clear_ips (>256 entries) */
    char tmp_oom[] = "/tmp/xdns_oom_ips_XXXXXX";
    int ofd = mkstemp(tmp_oom);
    assert(ofd >= 0);
    FILE *ofp = fdopen(ofd, "w");
    assert(ofp != NULL);
    for (int i = 1; i <= 70; i++) {
        fprintf(ofp, "1.2.3.%d\n", i);
    }
    fclose(ofp);
    g_fail_realloc = 1;
    assert(cmd_load_ips(tmp_oom) == 1);
    unlink(tmp_oom);

    /* OOM realloc failure inside parse_domains_file_hashes / cmd_load_domains (>64 entries) */
    char tmp_dom_oom[] = "/tmp/xdns_oom_dom_XXXXXX";
    int dofd = mkstemp(tmp_dom_oom);
    assert(dofd >= 0);
    FILE *dofp = fdopen(dofd, "w");
    assert(dofp != NULL);
    for (int i = 1; i <= 70; i++) {
        fprintf(dofp, "oom-dom-%d.example.com\n", i);
    }
    fclose(dofp);
    g_fail_realloc = 1;
    assert(cmd_load_domains(tmp_dom_oom) == 1);
    g_fail_realloc = 0;
    unlink(tmp_dom_oom);

    mock_reset();
    g_fake_max_entries_override = 300;
    g_infinite_get_next_key = 1;
    g_ip_map[0].used = 1;
    g_ip_map[0].key = htonl(0x01010101U);
    g_ip_map[0].expire_ts = 100ULL;
    g_fail_realloc = 1;
    assert(cmd_clear_ips() == 1);
    g_fail_realloc = 0;

    printf("[PASS] test_realloc_percpu_and_loop_cap\n");
}

/* ---------- Test 5: Userspace Mock-BPF Packet, NAT, Session & Connect4 Harness ---------- */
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
    /* Relocate skb->data into g_skb_buf_b to verify callers reload data/data_end pointers */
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

static void init_skb_buffers(void)
{
    if (!g_skb_buf_a) {
        int flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_32BIT
        flags |= MAP_32BIT;
#endif
        g_skb_buf_a = mmap((void *)0x20000000ULL, 8192, PROT_READ | PROT_WRITE, flags, -1, 0);
        g_skb_buf_b = mmap((void *)0x20010000ULL, 8192, PROT_READ | PROT_WRITE, flags, -1, 0);
        assert(g_skb_buf_a != MAP_FAILED && g_skb_buf_b != MAP_FAILED);
        assert((uintptr_t)g_skb_buf_a + 8192 <= 0xFFFFFFFFULL);
        assert((uintptr_t)g_skb_buf_b + 8192 <= 0xFFFFFFFFULL);
    }
    memset(g_skb_buf_a, 0, 8192);
    memset(g_skb_buf_b, 0, 8192);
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

static void seed_default_bpf_config(struct xdns_config *out_cfg)
{
    struct xdns_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.xkcp_dns_ip = htonl(0x7F000001U);   /* 127.0.0.1 */
    cfg.xkcp_dns_port = htons(5353);
    cfg.xkcp_tcp_ip = htonl(0xC0A80801U);   /* 192.168.8.1 */
    cfg.xkcp_tcp_port = htons(12345);
    cfg.xkcp_udp_ip = htonl(0xC0A80801U);   /* 192.168.8.1 */
    cfg.xkcp_udp_port = htons(12346);
    cfg.enabled = 1;
    __u32 k0 = 0;
    assert(bpf_map_update_elem(&xdns_config_map, &k0, &cfg, BPF_ANY) == 0);
    if (out_cfg)
        *out_cfg = cfg;
}

static void test_bpf_packet_and_session_flows(void)
{
    init_skb_buffers();
    mock_btf_reset();

    /* 1. parse_ipv4_unfragmented: ihl<5, ihl=6 (IP options), MF=1, frag_off!=0, DF=1 */
    unsigned char raw[1500];
    build_eth_ipv4(raw, 4, 0, IPPROTO_UDP, htonl(0xC0A8080AU), htonl(0x08080808U), 8);
    assert(parse_ipv4_unfragmented(raw, raw + 34) == NULL); /* ihl == 4 rejected */

    size_t l4_off = build_eth_ipv4(raw, 6, 0, IPPROTO_UDP, htonl(0xC0A8080AU), htonl(0x08080808U), 8);
    assert(l4_off == 38);
    assert(parse_ipv4_unfragmented(raw, raw + 34) == NULL); /* truncated before 24B IP hdr */
    assert(parse_ipv4_unfragmented(raw, raw + 38) != NULL); /* valid ihl == 6 accepted */

    build_eth_ipv4(raw, 5, htons(0x2000), IPPROTO_UDP, htonl(0xC0A8080AU), htonl(0x08080808U), 8);
    assert(parse_ipv4_unfragmented(raw, raw + 42) == NULL); /* MF == 1 rejected */

    build_eth_ipv4(raw, 5, htons(0x0001), IPPROTO_UDP, htonl(0xC0A8080AU), htonl(0x08080808U), 8);
    assert(parse_ipv4_unfragmented(raw, raw + 42) == NULL); /* non-zero frag offset rejected */

    build_eth_ipv4(raw, 5, htons(0x4000), IPPROTO_UDP, htonl(0xC0A8080AU), htonl(0x08080808U), 8);
    assert(parse_ipv4_unfragmented(raw, raw + 42) != NULL); /* DF == 1 unfragmented accepted */

    /* 2. Non-linear sk_buff pull_skb_if_needed + DNS DNAT + csum==0 vs BPF_F_MARK_MANGLED_0
     *    + lookalike raw.githubusercontent.com isolation + inbound session-before-learn */
    struct xdns_config cfg;
    seed_default_bpf_config(&cfg);
    __u64 gh_hash = xdns_hash_domain("github.com");
    __u8 one = 1;
    assert(bpf_map_update_elem(&xdns_domains, &gh_hash, &one, BPF_ANY) == 0);

    /* 2a. Outbound query for raw.githubusercontent.com MUST pass untouched */
    memset(raw, 0, sizeof(raw));
    l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_UDP, htonl(0xC0A8080AU), htonl(0x08080808U), 64);
    struct udphdr *udp = (struct udphdr *)(raw + l4_off);
    udp->source = htons(51000);
    udp->dest = htons(53);
    udp->check = htons(0x1234);
    struct dnshdr *dns = (struct dnshdr *)(raw + l4_off + sizeof(*udp));
    dns->id = htons(0x1111);
    dns->qdcount = htons(1);
    size_t qoff = l4_off + sizeof(*udp) + sizeof(*dns);
    qoff += encode_wire_name("raw.githubusercontent.com", raw + qoff, sizeof(raw) - qoff);
    raw[qoff++] = 0; raw[qoff++] = 1; /* A */
    raw[qoff++] = 0; raw[qoff++] = 1; /* IN */
    udp->len = htons((__u16)(qoff - l4_off));
    ((struct iphdr *)(raw + 14))->tot_len = htons((__u16)(qoff - 14));

    struct __sk_buff skb;
    setup_mock_skb(&skb, raw, (__u32)qoff, (__u32)qoff);
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    struct iphdr *out_ip = (struct iphdr *)(void *)(long)skb.data + 0;
    out_ip = (struct iphdr *)((unsigned char *)(void *)(long)skb.data + 14);
    assert(out_ip->daddr == htonl(0x08080808U)); /* untouched */

    /* 2b. Non-linear outbound query for api.github.com with udp->check == 0 (RFC 768) */
    memset(raw, 0, sizeof(raw));
    l4_off = build_eth_ipv4(raw, 6, 0, IPPROTO_UDP, htonl(0xC0A8080AU), htonl(0x08080808U), 64);
    udp = (struct udphdr *)(raw + l4_off);
    udp->source = htons(51001);
    udp->dest = htons(53);
    udp->check = 0; /* RFC 768 zero checksum: must skip bpf_l4_csum_replace */
    dns = (struct dnshdr *)(raw + l4_off + sizeof(*udp));
    dns->id = htons(0x2222);
    dns->qdcount = htons(1);
    qoff = l4_off + sizeof(*udp) + sizeof(*dns);
    qoff += encode_wire_name("api.github.com", raw + qoff, sizeof(raw) - qoff);
    raw[qoff++] = 0; raw[qoff++] = 1;
    raw[qoff++] = 0; raw[qoff++] = 1;
    udp->len = htons((__u16)(qoff - l4_off));
    ((struct iphdr *)(raw + 14))->tot_len = htons((__u16)(qoff - 14));

    g_l3_csum_count = 0;
    g_l4_csum_count = 0;
    g_skb_pull_count = 0;
    /* Truncate initial linear region at Ethernet + 24B IPv4 header (38 bytes) */
    setup_mock_skb(&skb, raw, (__u32)qoff, 38U);
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    assert(g_skb_pull_count >= 1);
    assert((void *)(long)skb.data == (void *)g_skb_buf_b); /* proved pointer reload after pull */
    out_ip = (struct iphdr *)(g_skb_buf_b + 14);
    struct udphdr *out_udp = (struct udphdr *)(g_skb_buf_b + 38);
    assert(out_ip->daddr == cfg.xkcp_dns_ip);
    assert(out_udp->dest == cfg.xkcp_dns_port);
    assert(g_l3_csum_count == 1);
    assert(g_l4_csum_count == 0); /* udp->check == 0 MUST skip L4 csum */

    /* 2c. Outbound query with udp->check != 0 must pass BPF_F_MARK_MANGLED_0 */
    udp->check = htons(0xBEEF);
    dns->id = htons(0x2223);
    g_l3_csum_count = 0;
    g_l4_csum_count = 0;
    setup_mock_skb(&skb, raw, (__u32)qoff, (__u32)qoff);
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    assert(g_l3_csum_count == 1);
    assert(g_l4_csum_count == 2);
    for (int i = 0; i < g_l4_csum_count; i++)
        assert((g_l4_csum_calls[i].flags & BPF_F_MARK_MANGLED_0) != 0);

    /* 3. Inbound UDP:5353 session-before-learn spoof rejection */
    memset(raw, 0, sizeof(raw));
    /* 3a. Spoofed source IP (!= cfg.xkcp_dns_ip) with A record 140.82.113.4 */
    l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_UDP, htonl(0xC0A80899U), htonl(0xC0A8080AU), 96);
    udp = (struct udphdr *)(raw + l4_off);
    udp->source = cfg.xkcp_dns_port;
    udp->dest = htons(51001);
    udp->check = htons(0x3333);
    dns = (struct dnshdr *)(raw + l4_off + sizeof(*udp));
    dns->id = htons(0x2222);
    dns->flags = htons(0x8180);
    dns->qdcount = htons(1);
    dns->ancount = htons(1);
    size_t roff = l4_off + sizeof(*udp) + sizeof(*dns);
    roff += encode_wire_name("api.github.com", raw + roff, sizeof(raw) - roff);
    raw[roff++] = 0; raw[roff++] = 1;
    raw[roff++] = 0; raw[roff++] = 1;
    unsigned char ptr_c00c[2] = { 0xC0, 0x0C };
    unsigned char gh_ip[4] = { 140, 82, 113, 4 };
    roff = append_rr(raw, roff, ptr_c00c, 2, 1, 1, 300, gh_ip, 4);
    udp->len = htons((__u16)(roff - l4_off));
    ((struct iphdr *)(raw + 14))->tot_len = htons((__u16)(roff - 14));

    __u32 gh_ip_be = htonl(0x8C527104U);
    setup_mock_skb(&skb, raw, (__u32)roff, (__u32)roff);
    assert(process_inbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_ip_set, &gh_ip_be) == NULL); /* NOT learned! */

    /* 3b. Correct saddr == cfg.xkcp_dns_ip, but missing xdns_sessions entry (unsolicited tx_id 0x9999) */
    ((struct iphdr *)(raw + 14))->saddr = cfg.xkcp_dns_ip;
    dns->id = htons(0x9999);
    setup_mock_skb(&skb, raw, (__u32)roff, 34U); /* also non-linear inbound */
    assert(process_inbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_ip_set, &gh_ip_be) == NULL); /* NOT learned! */

    /* 3c. Legitimate matching session (tx_id 0x2222) -> learns IP, reverse-SNATs, checks csum flags */
    dns->id = htons(0x2222);
    g_l4_csum_count = 0;
    setup_mock_skb(&skb, raw, (__u32)roff, 34U);
    assert(process_inbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_ip_set, &gh_ip_be) != NULL); /* Learned! */
    out_ip = (struct iphdr *)(g_skb_buf_b + 14);
    out_udp = (struct udphdr *)(g_skb_buf_b + 34);
    assert(out_ip->saddr == htonl(0x08080808U));
    assert(out_udp->source == htons(53));
    assert(g_l4_csum_count == 2);
    for (int i = 0; i < g_l4_csum_count; i++)
        assert((g_l4_csum_calls[i].flags & BPF_F_MARK_MANGLED_0) != 0);

    /* Replay of same response after session deletion must NOT learn a second rogue IP */
    unsigned char rogue_ip[4] = { 198, 51, 100, 77 };
    memcpy(raw + roff - 4, rogue_ip, 4);
    __u32 rogue_ip_be = htonl(0xC633644DU);
    setup_mock_skb(&skb, raw, (__u32)roff, (__u32)roff);
    assert(process_inbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_ip_set, &rogue_ip_be) == NULL);

    /* 4. TCP lifecycle: SYN -> FIN retention -> final ACK -> RST immediate delete -> non-proxied SYN cleanup */
    memset(raw, 0, sizeof(raw));
    l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_TCP, htonl(0xC0A8080AU), gh_ip_be, sizeof(struct tcphdr));
    struct tcphdr *tcp = (struct tcphdr *)(raw + l4_off);
    tcp->source = htons(52000);
    tcp->dest = htons(443);
    tcp->doff = 5;
    tcp->syn = 1;

    /* 4a. Self-loop guard: packet already destined to cfg.xkcp_tcp_ip is NOT redirected */
    ((struct iphdr *)(raw + 14))->daddr = cfg.xkcp_tcp_ip;
    setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*tcp)), (__u32)(l4_off + sizeof(*tcp)));
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    struct xdns_tcp_session_key tkey = {
        .client_ip = htonl(0xC0A8080AU),
        .client_port = htons(52000),
        .pad = 0,
    };
    assert(bpf_map_lookup_elem(&xdns_tcp_sessions, &tkey) == NULL);

    /* 4b. SYN to proxied IP 140.82.113.4 creates TCP session & DNATs */
    ((struct iphdr *)(raw + 14))->daddr = gh_ip_be;
    setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*tcp)), (__u32)(l4_off + sizeof(*tcp)));
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_tcp_sessions, &tkey) != NULL);
    out_ip = (struct iphdr *)(g_skb_buf_a + 14);
    assert(out_ip->daddr == cfg.xkcp_tcp_ip);

    /* 4c. Outbound FIN,ACK & Inbound FIN,ACK MUST retain xdns_tcp_sessions */
    tcp->syn = 0;
    tcp->fin = 1;
    tcp->ack = 1;
    setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*tcp)), (__u32)(l4_off + sizeof(*tcp)));
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_tcp_sessions, &tkey) != NULL);

    unsigned char in_tcp[128];
    memset(in_tcp, 0, sizeof(in_tcp));
    size_t in_off = build_eth_ipv4(in_tcp, 5, 0, IPPROTO_TCP, cfg.xkcp_tcp_ip, htonl(0xC0A8080AU), sizeof(struct tcphdr));
    struct tcphdr *itcp = (struct tcphdr *)(in_tcp + in_off);
    itcp->source = cfg.xkcp_tcp_port;
    itcp->dest = htons(52000);
    itcp->doff = 5;
    itcp->fin = 1;
    itcp->ack = 1;
    setup_mock_skb(&skb, in_tcp, (__u32)(in_off + sizeof(*itcp)), (__u32)(in_off + sizeof(*itcp)));
    assert(process_inbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_tcp_sessions, &tkey) != NULL); /* retained across FIN! */
    out_ip = (struct iphdr *)(g_skb_buf_a + 14);
    assert(out_ip->saddr == gh_ip_be);

    /* 4d. Final ACK still reverse-SNATs; RST deletes immediately */
    itcp->fin = 0;
    itcp->ack = 1;
    setup_mock_skb(&skb, in_tcp, (__u32)(in_off + sizeof(*itcp)), (__u32)(in_off + sizeof(*itcp)));
    assert(process_inbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_tcp_sessions, &tkey) != NULL);

    itcp->rst = 1;
    setup_mock_skb(&skb, in_tcp, (__u32)(in_off + sizeof(*itcp)), (__u32)(in_off + sizeof(*itcp)));
    assert(process_inbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_tcp_sessions, &tkey) == NULL); /* deleted on RST! */

    /* 4e. Re-establish then test reused ephemeral port SYN to non-proxied IP deletes stale session */
    tcp->fin = 0; tcp->ack = 0; tcp->rst = 0; tcp->syn = 1;
    ((struct iphdr *)(raw + 14))->daddr = gh_ip_be;
    setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*tcp)), (__u32)(l4_off + sizeof(*tcp)));
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_tcp_sessions, &tkey) != NULL);

    ((struct iphdr *)(raw + 14))->daddr = htonl(0x09090909U); /* unproxied 9.9.9.9 */
    setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*tcp)), (__u32)(l4_off + sizeof(*tcp)));
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem(&xdns_tcp_sessions, &tkey) == NULL);

    /* 5. 300-flow UDP NAT port allocation, collision probing, csum==0, and 30s idle reclamation */
    g_mock_ktime_ns = 10000000000ULL; /* t = 10s */
    for (int i = 0; i < 300; i++) {
        memset(raw, 0, 128);
        l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_UDP,
                                htonl(0xC0A80810U + ((__u32)i / 100U)),
                                gh_ip_be, sizeof(struct udphdr) + 4);
        udp = (struct udphdr *)(raw + l4_off);
        udp->source = htons((__u16)(40000 + i));
        udp->dest = htons(443);
        udp->len = htons(sizeof(struct udphdr) + 4);
        udp->check = (i == 0) ? 0 : htons(0x5555);
        g_l4_csum_count = 0;
        setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*udp) + 4), (__u32)(l4_off + sizeof(*udp) + 4));
        assert(process_outbound(&skb) == TC_ACT_UNSPEC);
        out_ip = (struct iphdr *)(g_skb_buf_a + 14);
        out_udp = (struct udphdr *)(g_skb_buf_a + 34);
        assert(out_ip->daddr == cfg.xkcp_udp_ip);
        assert(out_udp->dest == cfg.xkcp_udp_port);
        __u16 mport_host = ntohs(out_udp->source);
        assert(mport_host >= 20000 && mport_host < 60000);
        if (i == 0) {
            assert(g_l4_csum_count == 0);
        } else {
            assert(g_l4_csum_count == 3);
            for (int c = 0; c < 3; c++)
                assert((g_l4_csum_calls[c].flags & BPF_F_MARK_MANGLED_0) != 0);
        }
    }

    /* Reset sequence counter to 0 so all 16 probe steps [0..15] collide with active flows from t=10s */
    __u32 k0 = 0, seq_zero = 0;
    assert(bpf_map_update_elem(&xdns_udp_port_seq, &k0, &seq_zero, BPF_ANY) == 0);
    g_mock_ktime_ns = 25000000000ULL; /* t = 25s (15s idle <= 30s): MUST NOT hijack active slots */
    memset(raw, 0, 128);
    l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_UDP, htonl(0xC0A808FEU), gh_ip_be, sizeof(struct udphdr) + 4);
    udp = (struct udphdr *)(raw + l4_off);
    udp->source = htons(61000);
    udp->dest = htons(443);
    udp->len = htons(sizeof(struct udphdr) + 4);
    setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*udp) + 4), (__u32)(l4_off + sizeof(*udp) + 4));
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    out_ip = (struct iphdr *)(g_skb_buf_a + 14);
    assert(out_ip->daddr == gh_ip_be); /* unrewritten because all 16 probe slots active */

    /* Advance past 30s idle threshold (t = 45s -> 35s idle > 30s): reclaims slot 20000 & deletes old 5tuple */
    assert(bpf_map_update_elem(&xdns_udp_port_seq, &k0, &seq_zero, BPF_ANY) == 0);
    g_mock_ktime_ns = 45000000000ULL;
    struct xdns_udp_5tuple_key stale_ukey = {
        .client_ip = htonl(0xC0A80810U),
        .orig_dst_ip = gh_ip_be,
        .client_port = htons(40000),
        .orig_dst_port = htons(443),
    };
    assert(bpf_map_lookup_elem(&xdns_udp_5tuple, &stale_ukey) != NULL);
    setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*udp) + 4), (__u32)(l4_off + sizeof(*udp) + 4));
    assert(process_outbound(&skb) == TC_ACT_UNSPEC);
    out_ip = (struct iphdr *)(g_skb_buf_a + 14);
    out_udp = (struct udphdr *)(g_skb_buf_a + 34);
    assert(out_ip->daddr == cfg.xkcp_udp_ip);
    assert(out_udp->source == htons(20000));
    assert(bpf_map_lookup_elem(&xdns_udp_5tuple, &stale_ukey) == NULL); /* stale 5-tuple deleted! */

    /* Inbound UDP reverse-NAT restores client endpoint & skips L4 csum when udp->check == 0 */
    memset(raw, 0, 128);
    l4_off = build_eth_ipv4(raw, 5, 0, IPPROTO_UDP, cfg.xkcp_udp_ip, htonl(0xC0A808FEU), sizeof(struct udphdr) + 4);
    udp = (struct udphdr *)(raw + l4_off);
    udp->source = cfg.xkcp_udp_port;
    udp->dest = htons(20000);
    udp->len = htons(sizeof(struct udphdr) + 4);
    udp->check = 0;
    g_l4_csum_count = 0;
    setup_mock_skb(&skb, raw, (__u32)(l4_off + sizeof(*udp) + 4), (__u32)(l4_off + sizeof(*udp) + 4));
    assert(process_inbound(&skb) == TC_ACT_UNSPEC);
    out_ip = (struct iphdr *)(g_skb_buf_a + 14);
    out_udp = (struct udphdr *)(g_skb_buf_a + 34);
    assert(out_ip->saddr == gh_ip_be);
    assert(out_udp->source == htons(443));
    assert(out_udp->dest == htons(61000));
    assert(g_l4_csum_count == 0);

    /* 6. xdns_connect4 CIDR LPM matching + cookie -> sockops -> getsockopt + self-loop/zero guard */
    struct xdns_cidr_key cidr16 = {
        .prefixlen = 16,
        .addr = htonl(0x0A580000U), /* 10.88.0.0/16 */
    };
    assert(bpf_map_update_elem(&xdns_cidr_set, &cidr16, &one, BPF_ANY) == 0);

    struct bpf_sock_addr sa_ctx;
    memset(&sa_ctx, 0, sizeof(sa_ctx));
    sa_ctx.protocol = IPPROTO_TCP;
    sa_ctx.user_ip4 = htonl(0x0A581234U); /* 10.88.18.52 matches 10.88.0.0/16 */
    sa_ctx.user_port = htons(8443);
    g_mock_socket_cookie = 0x123456789ABCDEF0ULL;
    assert(xdns_connect4(&sa_ctx) == 1);
    assert(sa_ctx.user_ip4 == cfg.xkcp_tcp_ip);
    assert(sa_ctx.user_port == cfg.xkcp_tcp_port);

    struct bpf_sock_ops skops;
    memset(&skops, 0, sizeof(skops));
    skops.op = BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB;
    skops.local_ip4 = htonl(0x7F000001U);
    skops.local_port = 55000; /* host byte order per BPF ABI */
    assert(xdns_sockops(&skops) == 1);

    struct bpf_sock mock_sk;
    memset(&mock_sk, 0, sizeof(mock_sk));
    mock_sk.dst_ip4 = htonl(0x7F000001U);
    mock_sk.dst_port = 55000;
    struct sockaddr_in orig_dst;
    memset(&orig_dst, 0, sizeof(orig_dst));
    struct bpf_sockopt sopt;
    memset(&sopt, 0, sizeof(sopt));
    sopt.sk = &mock_sk;
    sopt.level = SOL_IP;
    sopt.optname = SO_ORIGINAL_DST;
    sopt.optval = &orig_dst;
    sopt.optval_end = (&orig_dst) + 1;
    sopt.retval = -1;
    assert(xdns_getsockopt(&sopt) == 1);
    assert(sopt.retval == 0);
    assert(orig_dst.sin_addr.s_addr == htonl(0x0A581234U));
    assert(orig_dst.sin_port == htons(8443));

    /* Self-loop & zero-endpoint guards in xdns_connect4 */
    struct xdns_cidr_key cidr_all = { .prefixlen = 0, .addr = 0 };
    assert(bpf_map_update_elem(&xdns_cidr_set, &cidr_all, &one, BPF_ANY) == 0);
    memset(&sa_ctx, 0, sizeof(sa_ctx));
    sa_ctx.protocol = IPPROTO_TCP;
    sa_ctx.user_ip4 = cfg.xkcp_tcp_ip; /* self-loop! */
    sa_ctx.user_port = htons(443);
    assert(xdns_connect4(&sa_ctx) == 1);
    assert(sa_ctx.user_ip4 == cfg.xkcp_tcp_ip && sa_ctx.user_port == htons(443));

    struct xdns_config zero_tcp_cfg = cfg;
    zero_tcp_cfg.xkcp_tcp_port = 0;
    assert(bpf_map_update_elem(&xdns_config_map, &k0, &zero_tcp_cfg, BPF_ANY) == 0);
    sa_ctx.user_ip4 = htonl(0x01010101U);
    sa_ctx.user_port = htons(443);
    assert(xdns_connect4(&sa_ctx) == 1);
    assert(sa_ctx.user_ip4 == htonl(0x01010101U) && sa_ctx.user_port == htons(443));

    /* 7. account_session SMP out-of-order slot invariance + session_rate_bps */
    struct xdns_tcp_session_val sv;
    memset(&sv, 0, sizeof(sv));
    sv.est_slot = 10; /* slot 10 = [40s..43s] */
    sv.cur_s_bytes = 1000;
    sv.prev_s_bytes = 400;
    sv.bytes = 1400;
    sv.packets = 2;

    /* Out-of-order CPU packet arriving with timestamp from slot 9 (39s < 40s) */
    account_session(&sv, 500, 39ULL * 1000000000ULL);
    assert(sv.est_slot == 10);       /* MUST NOT regress to 9! */
    assert(sv.cur_s_bytes == 1000);  /* current slot window preserved */
    assert(sv.prev_s_bytes == 400);
    assert(sv.bytes == 1900);        /* cumulative byte counter still updated */
    assert(sv.packets == 3);

    /* Advance by 1 slot to slot 11 (44s): prev_s_bytes becomes 1000 */
    account_session(&sv, 2000, 44ULL * 1000000000ULL);
    assert(sv.est_slot == 11);
    assert(sv.prev_s_bytes == 1000);
    assert(sv.cur_s_bytes == 2000);
    assert(session_rate_bps(&sv, 46U) == (unsigned int)((1000ULL * 2 + 2000ULL * 2) * 8 / 16));

    /* Advance by 2 slots to slot 13 (52s): prev_s_bytes resets to 0 */
    account_session(&sv, 800, 52ULL * 1000000000ULL);
    assert(sv.est_slot == 13);
    assert(sv.prev_s_bytes == 0);
    assert(sv.cur_s_bytes == 800);

    mock_btf_reset();
    printf("[PASS] test_bpf_packet_and_session_flows\n");
}

static void print_abi_summary(void)
{
    printf("ABI sizeof(xdns_session_key)=%zu sizeof(xdns_session_val)=%zu "
           "[orig_dst_ip=%zu, orig_dst_port=%zu, pad=%zu, timestamp=%zu, name_hash=%zu]\n",
           sizeof(struct xdns_session_key), sizeof(struct xdns_session_val),
           offsetof(struct xdns_session_val, orig_dst_ip),
           offsetof(struct xdns_session_val, orig_dst_port),
           offsetof(struct xdns_session_val, pad),
           offsetof(struct xdns_session_val, timestamp),
           offsetof(struct xdns_session_val, name_hash));
    printf("ABI sizeof(xdns_tcp_session_key)=%zu sizeof(xdns_tcp_session_val)=%zu "
           "[orig_dst_ip=%zu, orig_dst_port=%zu, pad=%zu, timestamp=%zu, packets=%zu, bytes=%zu, cur_s_bytes=%zu, prev_s_bytes=%zu, est_slot=%zu, reserved=%zu]\n",
           sizeof(struct xdns_tcp_session_key), sizeof(struct xdns_tcp_session_val),
           offsetof(struct xdns_tcp_session_val, orig_dst_ip),
           offsetof(struct xdns_tcp_session_val, orig_dst_port),
           offsetof(struct xdns_tcp_session_val, pad),
           offsetof(struct xdns_tcp_session_val, timestamp),
           offsetof(struct xdns_tcp_session_val, packets),
           offsetof(struct xdns_tcp_session_val, bytes),
           offsetof(struct xdns_tcp_session_val, cur_s_bytes),
           offsetof(struct xdns_tcp_session_val, prev_s_bytes),
           offsetof(struct xdns_tcp_session_val, est_slot),
           offsetof(struct xdns_tcp_session_val, reserved));
    printf("ABI sizeof(xdns_udp_5tuple_key)=%zu sizeof(xdns_udp_nat_val)=%zu "
           "[client_ip=%zu, orig_dst_ip=%zu, client_port=%zu, orig_dst_port=%zu, mapped_sport=%zu, pad=%zu, timestamp=%zu]\n",
           sizeof(struct xdns_udp_5tuple_key), sizeof(struct xdns_udp_nat_val),
           offsetof(struct xdns_udp_nat_val, client_ip),
           offsetof(struct xdns_udp_nat_val, orig_dst_ip),
           offsetof(struct xdns_udp_nat_val, client_port),
           offsetof(struct xdns_udp_nat_val, orig_dst_port),
           offsetof(struct xdns_udp_nat_val, mapped_sport),
           offsetof(struct xdns_udp_nat_val, pad),
           offsetof(struct xdns_udp_nat_val, timestamp));
    printf("ABI sizeof(xdns_config)=%zu [dns_ip=%zu, dns_port=%zu, dns_pad=%zu, tcp_ip=%zu, tcp_port=%zu, tcp_pad=%zu, enabled=%zu, udp_ip=%zu, udp_port=%zu, udp_pad=%zu]\n",
           sizeof(struct xdns_config),
           offsetof(struct xdns_config, xkcp_dns_ip),
           offsetof(struct xdns_config, xkcp_dns_port),
           offsetof(struct xdns_config, dns_pad),
           offsetof(struct xdns_config, xkcp_tcp_ip),
           offsetof(struct xdns_config, xkcp_tcp_port),
           offsetof(struct xdns_config, tcp_pad),
           offsetof(struct xdns_config, enabled),
           offsetof(struct xdns_config, xkcp_udp_ip),
           offsetof(struct xdns_config, xkcp_udp_port),
           offsetof(struct xdns_config, udp_pad));
    printf("ABI sizeof(xdns_cidr_key)=%zu sizeof(xdns_cookie_val)=%zu sizeof(xdns_stats)=%zu sizeof(xdns_ip_traffic)=%zu sizeof(xdns_ip_name)=%zu\n",
           sizeof(struct xdns_cidr_key), sizeof(struct xdns_cookie_val),
           sizeof(struct xdns_stats), sizeof(struct xdns_ip_traffic), sizeof(struct xdns_ip_name));
}

static void test_domain_validation_atomic_and_diff_reload(void)
{
    mock_reset();

    char tmp_dir[] = "/tmp/xdns_dom_test_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);
    char dom_file[PATH_MAX];
    snprintf(dom_file, sizeof(dom_file), "%s/proxy_domains.txt", tmp_dir);

    /* 1. Trailing-dot FQDN & wildcard normalization + atomic persistence */
    assert(cmd_add_domain("Example.COM.", dom_file) == 0);
    assert(cmd_add_domain("*.Sub-01.Example.COM.", dom_file) == 0);
    assert(mock_active_domains_count() == 2);

    /* Duplicate (different case / without trailing dot) must not duplicate file line */
    assert(cmd_add_domain("example.com", dom_file) == 0);
    assert(mock_active_domains_count() == 2);

    FILE *fp = fopen(dom_file, "r");
    assert(fp != NULL);
    char lines[8][256];
    int nlines = 0;
    while (nlines < 8 && fgets(lines[nlines], sizeof(lines[nlines]), fp))
        nlines++;
    fclose(fp);
    assert(nlines == 2);
    assert(strcmp(lines[0], "example.com\n") == 0);
    assert(strcmp(lines[1], "sub-01.example.com\n") == 0);

    /* 2. Strict RFC 1035 rejection: empty, leading/trailing '-', '..', >63 label, >253 total, invalid chars */
    char over63[80];
    memset(over63, 'a', 64);
    memcpy(over63 + 64, ".com", 5);

    char exact253[260];
    /* 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 */
    memset(exact253, 'x', 63); exact253[63] = '.';
    memset(exact253 + 64, 'y', 63); exact253[127] = '.';
    memset(exact253 + 128, 'z', 63); exact253[191] = '.';
    memset(exact253 + 192, 'w', 61); exact253[253] = '\0';
    assert(strlen(exact253) == 253);

    char over253[260];
    memcpy(over253, exact253, 253);
    over253[253] = 'q'; /* 62-char last label -> total 254 > 253 */
    over253[254] = '\0';

    const char *bad_domains[] = {
        "",
        ".",
        "..",
        "*. ",
        "-bad.com",
        "bad-.com",
        "a.-bad.com",
        "a.bad-.com",
        "a..b.com",
        "example.com..",
        "bad_underscore.com",
        "bad/slash.com",
        "evil.com;id",
        "two tokens.com",
        over63,
        over253,
    };
    for (size_t i = 0; i < sizeof(bad_domains) / sizeof(bad_domains[0]); i++) {
        assert(cmd_add_domain(bad_domains[i], dom_file) == 1);
        assert(cmd_del_domain(bad_domains[i], dom_file) == 1);
    }
    assert(mock_active_domains_count() == 2);

    /* Exact 253-byte valid domain (+ trailing dot = 254 input chars) MUST succeed */
    char exact253_dot[264];
    snprintf(exact253_dot, sizeof(exact253_dot), "%s.", exact253);
    assert(cmd_add_domain(exact253_dot, dom_file) == 0);
    assert(mock_active_domains_count() == 3);
    assert(cmd_del_domain(exact253, dom_file) == 0);
    assert(mock_active_domains_count() == 2);

    /* Write failure (unwritable directory path) MUST return non-zero error */
    assert(cmd_add_domain("valid.org", "/nonexistent_xdns_dir_99999/proxy_domains.txt") == 1);

    /* 3. Missing explicit file on cmd_reload_domains MUST fail BEFORE mutating live BPF map */
    g_dom_delete_calls = 0;
    assert(cmd_reload_domains("/nonexistent_xdns_dir_99999/missing_domains.txt") == 1);
    assert(g_dom_delete_calls == 0);
    assert(mock_active_domains_count() == 2);

    /* 4. Differential cmd_reload_domains: upserts new keys BEFORE pruning stale keys (no 0-entry window) */
    fp = fopen(dom_file, "w");
    assert(fp != NULL);
    fprintf(fp, "# updated domains\nExample.COM.\nNew-Host.Net.\n");
    fclose(fp);

    g_dom_delete_calls = 0;
    g_min_active_domains_seen = mock_active_domains_count(); /* starts at 2 */
    assert(cmd_reload_domains(dom_file) == 0);
    assert(g_dom_delete_calls == 1);        /* ONLY sub-01.example.com deleted; example.com kept in place */
    assert(g_min_active_domains_seen >= 2); /* map count went 2 -> 3 -> 2, NEVER dropped to 0 or 1! */
    assert(mock_active_domains_count() == 2);

    __u64 h_keep = xdns_hash_domain("example.com");
    __u64 h_new = xdns_hash_domain("new-host.net");
    __u64 h_stale = xdns_hash_domain("sub-01.example.com");
    int saw_keep = 0, saw_new = 0, saw_stale = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_dom_map[i].used) continue;
        if (g_dom_map[i].key == h_keep) saw_keep = 1;
        if (g_dom_map[i].key == h_new) saw_new = 1;
        if (g_dom_map[i].key == h_stale) saw_stale = 1;
    }
    assert(saw_keep && saw_new && !saw_stale);

    assert(cmd_list_domains(dom_file) == 0);
    unlink(dom_file);
    rmdir(tmp_dir);
    printf("[PASS] test_domain_validation_atomic_and_diff_reload\n");
}

static void test_hash_set_dedup_and_diff_parity(void)
{
    mock_reset();

    /* 1. xdns_parse_ipv4_fast vs inet_pton(AF_INET) parity */
    const char *ip_cases[] = {
        "0.0.0.0", "1.2.3.4", "192.168.8.1", "255.255.255.255",
        "01.2.3.4", "1.02.3.4", "256.0.0.1", "1.2.3", "1.2.3.4.5",
        "1.2.3.4x", "", "999.999.999.999", ".1.2.3", "1.2.3.", "1..2.3"
    };
    for (size_t i = 0; i < sizeof(ip_cases) / sizeof(ip_cases[0]); i++) {
        struct in_addr ref_in;
        int ref_ok = (inet_pton(AF_INET, ip_cases[i], &ref_in) == 1);
        __u32 fast_be = 0;
        int fast_ok = xdns_parse_ipv4_fast(ip_cases[i], &fast_be);
        assert(fast_ok == ref_ok);
        if (ref_ok)
            assert(fast_be == ref_in.s_addr);
    }

    /* 2. normalize_domain_and_hash vs normalize_domain + xdns_hash_domain parity */
    const char *dom_cases[] = {
        "", "   \n", "  # comment\n", "Example.COM.", "*.Sub-01.Example.COM.",
        ".LeadingDot.Net", "bad_underscore.com", "*. ", "-bad.com", "a..b.com",
        "ok.com # trailing comment\n", "two tokens.com"
    };
    for (size_t i = 0; i < sizeof(dom_cases) / sizeof(dom_cases[0]); i++) {
        char norm[256];
        normalize_domain(dom_cases[i], norm, sizeof(norm));
        __u64 fused_h = 0;
        int rc = normalize_domain_and_hash(dom_cases[i], &fused_h);
        if (norm[0] != '\0') {
            assert(rc == 1);
            assert(fused_h == xdns_hash_domain(norm));
        } else {
            assert(rc <= 0);
        }
    }

    /* 3. cmd_load_ips with >64 unique IPs (including 0.0.0.0) and >64 unique CIDRs (including 0.0.0.0/0) */
    char tmp_ips[] = "/tmp/xdns_hs_ips_XXXXXX";
    int ip_fd = mkstemp(tmp_ips);
    assert(ip_fd >= 0);
    FILE *fp = fdopen(ip_fd, "w");
    assert(fp != NULL);
    fprintf(fp, "# zero key edge cases + duplicates + >64 growth\n");
    fprintf(fp, "0.0.0.0\n0.0.0.0\n");
    fprintf(fp, "0.0.0.0/0\n0.0.0.123/0\n");
    for (int i = 1; i <= 149; i++) {
        fprintf(fp, "198.18.0.%d\n", i);
        if (i % 5 == 0)
            fprintf(fp, "  198.18.0.%d # dup\n", i);
    }
    for (int i = 1; i <= 79; i++) {
        fprintf(fp, "172.16.%d.99/24\n", i);
        if (i % 4 == 0)
            fprintf(fp, "172.16.%d.0/24\n", i);
    }
    fclose(fp);

    /* Seed stale static IPs, dynamic IP, and stale CIDRs */
    for (int i = 0; i < 20; i++) {
        g_ip_map[i].used = 1;
        g_ip_map[i].key = htonl(0xC7000100U + (__u32)i); /* 199.0.1.i stale static */
        g_ip_map[i].expire_ts = 0xFFFFFFFFFFFFFFFFULL;
    }
    g_ip_map[20].used = 1;
    g_ip_map[20].key = htonl(0x08080808U); /* dynamic IP: must survive */
    g_ip_map[20].expire_ts = 77777ULL;
    for (int i = 0; i < 10; i++) {
        g_cidr_map[i].used = 1;
        g_cidr_map[i].key.prefixlen = 24;
        g_cidr_map[i].key.addr = htonl(0x0A640000U + ((__u32)i << 8)); /* 10.100.i.0/24 stale */
    }

    assert(cmd_load_ips(tmp_ips) == 0);

    int ip_cnt = 0, saw_zero_ip = 0, saw_dyn = 0, saw_stale_ip = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_ip_map[i].used) continue;
        ip_cnt++;
        if (g_ip_map[i].key == 0 && g_ip_map[i].expire_ts == 0xFFFFFFFFFFFFFFFFULL) saw_zero_ip = 1;
        if (g_ip_map[i].key == htonl(0x08080808U) && g_ip_map[i].expire_ts == 77777ULL) saw_dyn = 1;
        if ((ntohl(g_ip_map[i].key) & 0xFFFFFF00U) == 0xC7000100U) saw_stale_ip = 1;
    }
    assert(ip_cnt == 151); /* 0.0.0.0 + 149 static + 1 dynamic */
    assert(saw_zero_ip && saw_dyn && !saw_stale_ip);

    int cidr_cnt = 0, saw_zero_cidr = 0, saw_stale_cidr = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_cidr_map[i].used) continue;
        cidr_cnt++;
        if (g_cidr_map[i].key.prefixlen == 0 && g_cidr_map[i].key.addr == 0) saw_zero_cidr = 1;
        if ((ntohl(g_cidr_map[i].key.addr) & 0xFFFF0000U) == 0x0A640000U) saw_stale_cidr = 1;
    }
    assert(cidr_cnt == 80); /* 0.0.0.0/0 + 79 /24 CIDRs */
    assert(saw_zero_cidr && !saw_stale_cidr);
    unlink(tmp_ips);

    /* 4. cmd_load_domains & cmd_reload_domains with >64 unique domains + stale pruning */
    mock_reset();
    char tmp_doms[] = "/tmp/xdns_hs_doms_XXXXXX";
    int dom_fd = mkstemp(tmp_doms);
    assert(dom_fd >= 0);
    fp = fdopen(dom_fd, "w");
    assert(fp != NULL);
    fprintf(fp, "# comment\n\nbad_domain.com\n");
    for (int i = 0; i < 150; i++) {
        fprintf(fp, "host-%03d.example.org\n", i);
        if (i % 7 == 0)
            fprintf(fp, "*.HOST-%03d.example.org.\n", i);
    }
    fclose(fp);

    /* Seed 30 overlapping + 40 stale domains */
    for (int i = 0; i < 30; i++) {
        char buf[64];
        snprintf(buf, sizeof(buf), "host-%03d.example.org", i);
        g_dom_map[i].used = 1;
        g_dom_map[i].key = xdns_hash_domain(buf);
        g_dom_map[i].val = 1;
    }
    for (int i = 0; i < 40; i++) {
        char buf[64];
        snprintf(buf, sizeof(buf), "stale-%03d.old.net", i);
        g_dom_map[30 + i].used = 1;
        g_dom_map[30 + i].key = xdns_hash_domain(buf);
        g_dom_map[30 + i].val = 1;
    }

    g_dom_delete_calls = 0;
    g_min_active_domains_seen = mock_active_domains_count();
    assert(cmd_reload_domains(tmp_doms) == 0);
    assert(g_dom_delete_calls == 40);
    assert(g_min_active_domains_seen >= 70);
    assert(mock_active_domains_count() == 150);

    mock_reset();
    assert(cmd_load_domains(tmp_doms) == 0);
    assert(mock_active_domains_count() == 150);
    unlink(tmp_doms);

    printf("[PASS] test_hash_set_dedup_and_diff_parity\n");
}

int main(void)
{
    print_abi_summary();
    test_qname_hashing();
    test_dns_answer_parsing();
    test_cidr_and_ctl_commands();
    test_domain_validation_atomic_and_diff_reload();
    test_realloc_percpu_and_loop_cap();
    test_hash_set_dedup_and_diff_parity();
    test_bpf_packet_and_session_flows();
    printf("All xdns-bpf C unit tests passed!\n");
    return 0;
}
