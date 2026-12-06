#ifndef _XDNS_BPF_H_
#define _XDNS_BPF_H_

#include <linux/types.h>

#define XDNS_FNV1A_64_OFFSET 14695981039346656037ULL
#define XDNS_FNV1A_64_PRIME  1099511628211ULL
#define XDNS_MAX_DNS_ANSWERS 8

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wpadded"
#endif

/* Session tracking key for DNS queries */
struct xdns_session_key {
    __u32 client_ip;
    __u16 client_port;
    __u16 tx_id;
};

/* Session tracking value (original DNS server destination) */
struct xdns_session_val {
    __u32 orig_dst_ip;
    __u16 orig_dst_port;
    __u16 pad;
    __u64 timestamp;
    __u64 name_hash; /* FNV-1a of the proxy-list name that matched */
};

/* Session tracking key for TCP transparent redirect */
struct xdns_tcp_session_key {
    __u32 client_ip;   /* Network byte order */
    __u16 client_port; /* Network byte order */
    __u16 pad;
};

/* Session tracking value for TCP transparent redirect */
struct xdns_tcp_session_val {
    __u32 orig_dst_ip;   /* Network byte order */
    __u16 orig_dst_port; /* Network byte order */
    __u16 pad;
    __u64 timestamp;
    __u64 packets;
    __u64 bytes;
    __u32 cur_s_bytes;   /* Bytes in the current 4s rate slot */
    __u32 prev_s_bytes;  /* Bytes in the previous 4s rate slot */
    __u32 est_slot;      /* Monotonic seconds / 4 */
    __u32 reserved;
};

/* Session tracking key for UDP transparent redirect (5-tuple) */
struct xdns_udp_5tuple_key {
    __u32 client_ip;     /* Network byte order */
    __u32 orig_dst_ip;   /* Network byte order */
    __u16 client_port;   /* Network byte order */
    __u16 orig_dst_port; /* Network byte order */
};

/* Reverse-lookup value keyed by allocated mapped_sport */
struct xdns_udp_nat_val {
    __u32 client_ip;     /* Network byte order */
    __u32 orig_dst_ip;   /* Network byte order */
    __u16 client_port;   /* Network byte order */
    __u16 orig_dst_port; /* Network byte order */
    __u16 mapped_sport;  /* Network byte order */
    __u16 pad;
    __u64 timestamp;
};

/* LPM trie key for CIDR static redirect rules */
struct xdns_cidr_key {
    __u32 prefixlen;
    __u32 addr;          /* Network byte order */
};

/* Host socket cookie tracking value for connect4 -> sockops -> getsockopt */
struct xdns_cookie_val {
    __u32 orig_dst_ip;   /* Network byte order */
    __u16 orig_dst_port; /* Network byte order */
    __u16 pad;
};

/* Runtime configuration passed from userspace via Map */
struct xdns_config {
    __u32 xkcp_dns_ip;    /* Network byte order, e.g. 127.0.0.1 */
    __u16 xkcp_dns_port;  /* Network byte order, e.g. 5353 */
    __u16 dns_pad;
    __u32 xkcp_tcp_ip;    /* Network byte order, e.g. 192.168.8.1 */
    __u16 xkcp_tcp_port;  /* Network byte order, e.g. 12345 */
    __u16 tcp_pad;
    __u32 enabled;        /* 1 = active, 0 = bypass all */
    __u32 xkcp_udp_ip;    /* Network byte order, e.g. 192.168.8.1 (0 = disabled) */
    __u16 xkcp_udp_port;  /* Network byte order, e.g. 12346 */
    __u16 udp_pad;
};

/* Operational statistics. DNS counters mean the same thing on TC and host:
 * proxied is a query actually redirected to the forwarder, passed is a query
 * left on its original resolver, failed is a redirect or reply that could
 * not be completed. Host UDP cannot see the qname, so every UDP/53 rewrite
 * there is proxied rather than passed.
 */
struct xdns_stats {
    __u64 dns_queries_proxied;
    __u64 dns_queries_passed;
    __u64 dns_forward_failed;
    __u64 dns_answers_learned;
    __u64 tcp_connections;
    __u64 tcp_packets;
    __u64 tcp_bytes;
    __u64 udp_packets;
    __u64 udp_bytes;
};

/* Per hijacked IPv4 address. Values are per-CPU and summed in userspace. */
struct xdns_ip_traffic {
    __u64 packets;
    __u64 bytes;
    __u64 connections;
};

/* Proxy-list domain hash remembered with each learned address. */
struct xdns_ip_name {
    __u64 hash;
};

/* DNS Resource Record header in answer */
struct xdns_rr_hdr {
    __u16 name_ptr;   /* 0xc0xx or label pointer */
    __u16 type;       /* 1 = A, 28 = AAAA */
    __u16 class;      /* 1 = IN */
    __u32 ttl;        /* seconds */
    __u16 rdlength;   /* 4 for IPv4 */
} __attribute__((packed));

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* Compile-time kernel/userspace ABI layout checks */
_Static_assert(XDNS_MAX_DNS_ANSWERS == 8, "XDNS_MAX_DNS_ANSWERS must be 8");
_Static_assert(sizeof(struct xdns_session_key) == 8, "xdns_session_key size");
_Static_assert(sizeof(struct xdns_session_val) == 24, "xdns_session_val size");
_Static_assert(__builtin_offsetof(struct xdns_session_val, orig_dst_ip) == 0, "offset orig_dst_ip");
_Static_assert(__builtin_offsetof(struct xdns_session_val, orig_dst_port) == 4, "offset orig_dst_port");
_Static_assert(__builtin_offsetof(struct xdns_session_val, pad) == 6, "offset pad");
_Static_assert(__builtin_offsetof(struct xdns_session_val, timestamp) == 8, "offset timestamp");
_Static_assert(__builtin_offsetof(struct xdns_session_val, name_hash) == 16, "offset name_hash");

_Static_assert(sizeof(struct xdns_tcp_session_key) == 8, "xdns_tcp_session_key size");
_Static_assert(sizeof(struct xdns_tcp_session_val) == 48, "xdns_tcp_session_val size");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, orig_dst_ip) == 0, "tcp orig_dst_ip");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, orig_dst_port) == 4, "tcp orig_dst_port");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, pad) == 6, "tcp pad");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, timestamp) == 8, "tcp timestamp");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, packets) == 16, "tcp packets");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, bytes) == 24, "tcp bytes");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, cur_s_bytes) == 32, "tcp cur_s_bytes");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, prev_s_bytes) == 36, "tcp prev_s_bytes");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, est_slot) == 40, "tcp est_slot");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, reserved) == 44, "tcp reserved");

_Static_assert(sizeof(struct xdns_udp_5tuple_key) == 12, "xdns_udp_5tuple_key size");
_Static_assert(sizeof(struct xdns_udp_nat_val) == 24, "xdns_udp_nat_val size");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, client_ip) == 0, "udp client_ip");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, orig_dst_ip) == 4, "udp orig_dst_ip");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, client_port) == 8, "udp client_port");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, orig_dst_port) == 10, "udp orig_dst_port");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, mapped_sport) == 12, "udp mapped_sport");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, pad) == 14, "udp pad");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, timestamp) == 16, "udp timestamp");

_Static_assert(sizeof(struct xdns_cidr_key) == 8, "xdns_cidr_key size");
_Static_assert(sizeof(struct xdns_cookie_val) == 8, "xdns_cookie_val size");

_Static_assert(sizeof(struct xdns_config) == 28, "xdns_config size");
_Static_assert(__builtin_offsetof(struct xdns_config, xkcp_dns_ip) == 0, "cfg dns_ip");
_Static_assert(__builtin_offsetof(struct xdns_config, xkcp_dns_port) == 4, "cfg dns_port");
_Static_assert(__builtin_offsetof(struct xdns_config, dns_pad) == 6, "cfg dns_pad");
_Static_assert(__builtin_offsetof(struct xdns_config, xkcp_tcp_ip) == 8, "cfg tcp_ip");
_Static_assert(__builtin_offsetof(struct xdns_config, xkcp_tcp_port) == 12, "cfg tcp_port");
_Static_assert(__builtin_offsetof(struct xdns_config, tcp_pad) == 14, "cfg tcp_pad");
_Static_assert(__builtin_offsetof(struct xdns_config, enabled) == 16, "cfg enabled");
_Static_assert(__builtin_offsetof(struct xdns_config, xkcp_udp_ip) == 20, "cfg udp_ip");
_Static_assert(__builtin_offsetof(struct xdns_config, xkcp_udp_port) == 24, "cfg udp_port");
_Static_assert(__builtin_offsetof(struct xdns_config, udp_pad) == 26, "cfg udp_pad");

_Static_assert(sizeof(struct xdns_stats) == 72, "xdns_stats size");
_Static_assert(sizeof(struct xdns_ip_traffic) == 24, "xdns_ip_traffic size");
_Static_assert(sizeof(struct xdns_ip_name) == 8, "xdns_ip_name size");
_Static_assert(sizeof(struct xdns_rr_hdr) == 12, "xdns_rr_hdr size");

#endif /* _XDNS_BPF_H_ */
