#include "shared.h"
#include "metrics.h"

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define FIELD_MATCHES(field_val, pkt_val, inv) \
    ((field_val) == 0 ? 1 : ((inv) ? (pkt_val) != (field_val) : (pkt_val) == (field_val)))

#define SUBNET_MATCHES(rule_subnet, pkt_addr, inv) \
    ((rule_subnet).addr == 0 ? 1 : ((inv) ? !ip_in_subnet((pkt_addr), (rule_subnet)) : ip_in_subnet((pkt_addr), (rule_subnet))))

// Rate Limit Configuration
struct rate_limit_cfg rl_cfg SEC(".data");

// IPv4 Flow
struct flow_4
{
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8 proto;
    __u8 pad[3];
} __attribute__((aligned(16)));

// Ethernet Protocol Action Rules.
__u8 eth_protocol_actions[MAX_ETH_PROTOCOL] SEC(".data");

// Default action in the absence of a configured ethernet protocol action rule.
__u8 eth_protocol_def_action SEC(".data") = 0;

// Default action in the absence of a configured IPv4 protocol action rule.
__u8 ipv4_protocol_def_action SEC(".data") = 0;

// IPv4 Protocol and port action rules.
struct rule ipv4_rules[MAX_IPV4_RULES] SEC(".data");

__u8 stateless_mode SEC(".data") = 0;

struct
{
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, MAX_STATELESS_HOSTS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_trie_key);
    __type(value, __u8);
} stateless_known_hosts SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, MAX_STATELESS_HOSTS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_trie_key);
    __type(value, __u8);
} stateless_malicious_hosts SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_RATE_LIMIT_TABLE_SIZE);
    __type(key, __u32);
    __type(value, struct bucket);
} ipv4_src_rate_limit SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_RATE_LIMIT_TABLE_SIZE);
    __type(key, __u32);
    __type(value, struct bucket);
} ipv4_dst_rate_limit SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct bucket);
} ipv4_ins_rate_limit SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct metrics);
} metrics_map SEC(".maps");

static __always_inline int check_bucket(void *map, __u64 now, __u32 addr, struct limiter_cfg cfg)
{
    struct bucket *b = bpf_map_lookup_elem(map, &addr);
    if (!b)
    {
        struct bucket new_b =
            {
                .tokens = cfg.tokens_count - 1,
                .last_ts = now};
        bpf_map_update_elem(map, &addr, &new_b, BPF_NOEXIST);
        return op_pass;
    }
    __u64 elapsed = now - b->last_ts;
    __u64 new_tokens = elapsed * cfg.tokens_per_ns >> 30;

    if (new_tokens > 0)
    {
        b->tokens = b->tokens + new_tokens;
        if (b->tokens > cfg.tokens_count)
            b->tokens = cfg.tokens_count;
        b->last_ts = now;
    }
    if (b->tokens == 0)
        return op_drop;
    b->tokens--;
    return op_continue;
}

static __always_inline int rate_limit(struct metrics *stats, struct flow_4 f)
{
    if (!rl_cfg.mode)
        return op_continue;
    __u64 now = bpf_ktime_get_ns();

    if (rl_cfg.mode & RL_SRC)
    {
        int res = check_bucket(&ipv4_src_rate_limit, now, f.saddr, rl_cfg.src_cfg);
        if (res == op_drop)
        {
            stats->xdp_drop_src_rate_limited++;
            return res;
        }
    }
    if (rl_cfg.mode & RL_DST)
    {
        int res = check_bucket(&ipv4_dst_rate_limit, now, f.daddr, rl_cfg.dst_cfg);
        if (res == op_drop)
        {
            stats->xdp_drop_dst_rate_limited++;
            return res;
        }
    }
    if (rl_cfg.mode & RL_INS)
    {
        int res = check_bucket(&ipv4_ins_rate_limit, now, 0, rl_cfg.ins_cfg);
        if (res == op_drop)
        {
            stats->xdp_drop_ins_rate_limited++;
            return res;
        }
    }

    return op_continue;
}

static __always_inline struct lpm_trie_key lpm_key(struct flow_4 f)
{
    struct lpm_trie_key key = {
        .prefixlen = 32,
        .addr = bpf_htonl(f.saddr),
    };
    return key;
}

static __always_inline int parse_ipv4(struct xdp_md *ctx,
                                      struct metrics *stats,
                                      struct flow_4 *f,
                                      void *data,
                                      void *data_end,
                                      struct ethhdr *eth)
{
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
    {
        stats->xdp_drop_ipv4_bad_header++;
        return op_drop;
    }

    // ihl — length of the IP header in 32-bit words (minimum 5 = 20 bytes)
    if (iph->ihl < 5)
    {
        stats->xdp_drop_ipv4_bad_header++;
        return op_drop;
    }

    f->saddr = bpf_ntohl(iph->saddr);
    f->daddr = bpf_ntohl(iph->daddr);
    f->proto = iph->protocol;

    // pointer for the end of the IP header (we take into account the options via ihl)
    void *l4 = (void *)iph + iph->ihl * 4;

    if (iph->protocol == IPPROTO_TCP)
    {
        struct tcphdr *tcph = l4;
        if ((void *)(tcph + 1) > data_end)
        {
            stats->xdp_drop_bad_tcp++;
            return op_drop;
        }

        f->sport = bpf_ntohs(tcph->source);
        f->dport = bpf_ntohs(tcph->dest);
        stats->rx_tcp++;

        // TCP flag counters
        if (tcph->syn && !tcph->ack)
            stats->rx_tcp_syn++;
        if (tcph->fin)
            stats->rx_tcp_fin++;
        if (tcph->rst)
            stats->rx_tcp_rst++;
        if (tcph->syn && tcph->fin)
            stats->rx_tcp_bad_flags++; // SYN+FIN — incorrect combination
    }
    else if (iph->protocol == IPPROTO_UDP)
    {
        struct udphdr *udph = l4;
        if ((void *)(udph + 1) > data_end)
        {
            stats->xdp_drop_bad_udp++;
            return op_drop;
        }

        f->sport = bpf_ntohs(udph->source);
        f->dport = bpf_ntohs(udph->dest);
        stats->rx_udp++;
    }
    else if (iph->protocol == IPPROTO_ICMP)
    {
        f->sport = 0;
        f->dport = 0;
        stats->rx_icmp++;
    }
    else
    {
        f->sport = 0;
        f->dport = 0;
        stats->rx_not_configured_ipv4_proto++;
        return ipv4_protocol_def_action;
    }

    // Applying the rules
    for (int i = 0; i < MAX_IPV4_RULES; i++)
    {
        struct rule *rule = &ipv4_rules[i];
        if (rule->proto == 0 && rule->sport == 0 && rule->dport == 0 &&
            rule->saddr.addr == 0 && rule->daddr.addr == 0)
            break;

        if (!FIELD_MATCHES(rule->proto, f->proto, rule->inv_proto))
            continue;

        if (!FIELD_MATCHES(rule->sport, f->sport, rule->inv_sport))
            continue;

        if (!FIELD_MATCHES(rule->dport, f->dport, rule->inv_dport))
            continue;

        if (!SUBNET_MATCHES(rule->saddr, f->saddr, rule->inv_saddr))
            continue;

        if (!SUBNET_MATCHES(rule->daddr, f->daddr, rule->inv_daddr))
            continue;

        // The rule worked
        stats->rule_matched++;
        if (rule->action == op_pass)
            stats->rule_matched_pass++;
        else if (rule->action == op_drop)
            stats->rule_matched_drop++;

        return rule->action;
    }

    // None of the rules matched
    stats->rule_no_match++;
    return ipv4_protocol_def_action;
}

static __always_inline int parse_ipv6(struct xdp_md *ctx,
                                      struct metrics *stats,
                                      struct flow_4 *f,
                                      void *data,
                                      void *data_end,
                                      struct ethhdr *eth)
{
    // TODO: IPv6 implementation
    stats->rx_ipv6_not_implemented++;
    return eth_protocol_def_action;
}

static __always_inline int parse_packet(struct xdp_md *ctx,
                                        struct metrics *stats,
                                        struct flow_4 *f)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // Ethernet
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
    {
        stats->xdp_drop_not_ethernet++;
        return op_drop;
    }

    __u16 eth_proto = bpf_ntohs(eth->h_proto);

    barrier_var(eth_proto);

    __u8 action = eth_protocol_actions[eth_proto];
    if (action == op_def)
    {
        return eth_protocol_def_action;
    }
    else if (action == op_drop)
    {
        stats->xdp_drop_eth_action++;
        return op_drop;
    }
    else if (action == op_pass)
    {
        stats->xdp_pass_eth_action++;
        return op_pass;
    }
    else if (action != op_continue)
    {
        return action;
    }

    if (eth_proto == ETH_P_IP)
    {
        stats->rx_ipv4++;
        return parse_ipv4(ctx, stats, f, data, data_end, eth);
    }
    else if (eth_proto == ETH_P_IPV6)
    {
        stats->rx_ipv6++;
        return parse_ipv6(ctx, stats, f, data, data_end, eth);
    }
    else
    {
        stats->rx_not_configured_eth_type++;
        return eth_protocol_def_action;
    }
}

static __always_inline int check_stateless_maps(struct metrics *stats, struct flow_4 f)
{
    if (stateless_mode & STATELESS_DISABLE_MODE)
    {
        return op_continue;
    }
    struct lpm_trie_key key = lpm_key(f);
    if (stateless_mode & STATELESS_MALICIOUS_MODE)
    {
        __u8 *exist = bpf_map_lookup_elem(&stateless_malicious_hosts, &key);
        if (!exist)
            return op_continue;
        if (*exist)
        {
            stats->xdp_drop_malicious_hosts++;
            return op_drop;
        }
    }

    if (stateless_mode & STATELESS_KNOWN_MODE)
    {
        __u8 *exist = bpf_map_lookup_elem(&stateless_known_hosts, &key);
        if (!exist || !*exist)
        {
            stats->xdp_drop_no_known_hosts++;
            return op_drop;
        }
    }

    return op_continue;
}

static __always_inline struct metrics *statistics()
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&metrics_map, &key);
}

SEC("xdp")
int packet_filter(struct xdp_md *ctx)
{
    struct metrics *stats = statistics();
    if (!stats)
    {
        return XDP_ABORTED;
    }

    struct flow_4 f = {};
    stats->rx_total++;

    // Byte counter — packet length
    __u32 pkt_len = (__u32)((void *)(long)ctx->data_end - (void *)(long)ctx->data);
    stats->rx_bytes_total += pkt_len;

    int res = parse_packet(ctx, stats, &f);
    if (res == op_pass)
    {
        stats->xdp_pass++;
        stats->rx_bytes_passed += pkt_len;
        return XDP_PASS;
    }
    if (res == op_drop)
    {
        stats->xdp_drop++;
        stats->rx_bytes_dropped += pkt_len;
        return XDP_DROP;
    }
    if (res != op_continue)
    {
        stats->xdp_abort++;
        stats->xdp_abort_undefined_action++;
        return XDP_ABORTED;
    }

    res = rate_limit(stats, f);
    if (res == op_drop)
    {
        int sres = check_stateless_maps(stats, f);
        if (sres == op_pass)
        {
            // Rate-limited, but the stateless whitelist allowed the pass
            stats->xdp_pass_rate_limited_override++;
            stats->xdp_pass++;
            stats->rx_bytes_passed += pkt_len;
            return XDP_PASS;
        }
        if (sres == op_drop)
        {
            // Stateless has clearly dropped
            stats->xdp_drop++;
            stats->rx_bytes_dropped += pkt_len;
            return XDP_DROP;
        }
        if (sres != op_continue)
        {
            stats->xdp_abort++;
            stats->xdp_abort_undefined_action++;
            return XDP_ABORTED;
        }
        // sres == op_continue: stateless did not interfere, we apply rate-limit drop
        stats->xdp_drop++;
        stats->rx_bytes_dropped += pkt_len;
        return XDP_DROP;
    }

    if (res == op_pass)
    {
        stats->xdp_pass++;
        stats->rx_bytes_passed += pkt_len;
        return XDP_PASS;
    }

    if (res != op_continue)
    {
        stats->xdp_abort++;
        stats->xdp_abort_undefined_action++;
        return XDP_ABORTED;
    }

    stats->xdp_pass++;
    stats->rx_bytes_passed += pkt_len;
    return XDP_PASS;
}

char __license[] SEC("license") = "GPL";
