#ifndef SHARED_H
#define SHARED_H

#include <linux/types.h>

#define RL_SRC (1 << 0)
#define RL_DST (1 << 1)
#define RL_INS (1 << 2)

#define MAX_ETH_PROTOCOL (__UINT16_MAX__ + 1)
#define MAX_IPV4_RULES 64
#define MAX_STATELESS_HOSTS 10233021
#define MAX_RATE_LIMIT_TABLE_SIZE 1010

#define NS_PER_SEC 1000000000ULL

#define STATELESS_DISABLE_MODE (1 << 0)
#define STATELESS_KNOWN_MODE (1 << 1)
#define STATELESS_MALICIOUS_MODE (1 << 2)

enum Operation
{
    op_def = 0,
    op_pass = 1,
    op_drop = 2,
    op_continue = 3,
};

struct lpm_trie_key
{
    __u32 prefixlen;
    __u32 addr;
} __attribute__((packed));

struct limiter_cfg
{
    __u32 tokens_count;
    __u32 tokens_per_ns;
};

struct rate_limit_cfg
{
    __u8 mode;
    struct limiter_cfg src_cfg;
    struct limiter_cfg dst_cfg;
    struct limiter_cfg ins_cfg;
};

struct bucket
{
    __u64 tokens;
    __u64 last_ts;
};

struct addr_prefix
{
    __u32 addr;
    __u8 prefix;
} __attribute__((packed));

struct rule
{
    struct addr_prefix saddr;
    struct addr_prefix daddr;
    __u16 sport;
    __u16 dport;
    __u8 proto;
    __u8 action;
    __u8 inv_saddr : 1; // !saddr
    __u8 inv_daddr : 1; // !daddr
    __u8 inv_sport : 1; // !sport
    __u8 inv_dport : 1; // !dport
    __u8 inv_proto : 1; // !proto
    __u8 _pad : 3;
} __attribute__((packed));

static __always_inline int ip_in_subnet(__u32 ip, struct addr_prefix addr)
{
    if (addr.prefix == 0)
        return 1;
    if (addr.prefix > 32)
        return 0;

    __u32 mask = addr.prefix ? (~0u << (32 - addr.prefix)) : 0;
    return (ip & mask) == (addr.addr & mask);
}

#endif