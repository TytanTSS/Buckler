#ifndef METRICS_H
#define METRICS_H

#include <linux/types.h>

struct metrics
{
    // --- RX counters ---
    __u64 rx_total;
    __u64 rx_ipv4;
    __u64 rx_ipv6;
    __u64 rx_tcp;
    __u64 rx_udp;
    __u64 rx_icmp;
    __u64 rx_not_configured_ipv4_proto;
    __u64 rx_not_configured_eth_type;

    // --- XDP verdicts ---
    __u64 xdp_pass;
    __u64 xdp_drop;
    __u64 xdp_abort;

    // --- Drop reasons ---
    __u64 xdp_drop_not_ethernet;
    __u64 xdp_drop_ipv4_bad_header;
    __u64 xdp_drop_bad_tcp;
    __u64 xdp_drop_bad_udp;
    __u64 xdp_abort_undefined_action;

    // --- Rate limit ---
    __u64 xdp_drop_src_rate_limited;
    __u64 xdp_drop_dst_rate_limited;
    __u64 xdp_drop_ins_rate_limited;
    // Package was rate-limited, but stateless skipped it
    __u64 xdp_pass_rate_limited_override;

    // --- Stateless ---
    __u64 xdp_drop_malicious_hosts;
    __u64 xdp_drop_no_known_hosts;

    // --- Rule matching ---
    __u64 rule_matched;
    __u64 rule_matched_pass;
    __u64 rule_matched_drop;
    __u64 rule_no_match;

    // --- TCP flags ---
    __u64 rx_tcp_syn;
    __u64 rx_tcp_fin;
    __u64 rx_tcp_rst;
    __u64 rx_tcp_bad_flags; // SYN+FIN at the same time

    // --- IPv6 ---
    __u64 rx_ipv6_not_implemented;

    // --- Ethernet layer ---
    __u64 xdp_drop_eth_action;
    __u64 xdp_pass_eth_action;

    // --- Byte counters ---
    __u64 rx_bytes_total;
    __u64 rx_bytes_passed;
    __u64 rx_bytes_dropped;
};

#endif