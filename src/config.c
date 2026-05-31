#include "app_config.h"
#include "shared.h"
#include "proto_parser.h"
#include "csv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <toml.h>
#include <arpa/inet.h>
#include <linux/types.h>

typedef struct
{
    __u16 ether_type;
    __u8 action;
} EthRule;

typedef struct
{
    __u8 protocol_invert;
    __u8 protocol;
    __u8 saddr_invert;
    __u32 saddr;
    __u8 sprefix;
    __u8 daddr_invert;
    __u32 daddr;
    __u8 dprefix;
    __u8 sport_invert;
    __u16 sport;
    __u8 dport_invert;
    __u16 dport;
    __u8 action;
} IPv4Rule;

typedef struct
{
    __u8 ethernet;
    __u8 ipv4;
} ProtocolDefault;

typedef struct
{
    __u8 known_mode;
    __u8 malicious_mode;
} StatelessHostsFilter;

typedef struct
{
    StatelessHostsFilter stateless_hosts_filter;
    struct rate_limit_cfg rate_limit;
    ProtocolDefault protocol_default;
    EthRule *eth_rules;
    int eth_rules_count;
    IPv4Rule *ipv4_rules;
    int ipv4_rules_count;
} TomlConfig;

static void parse_rate_limit_section(toml_table_t *tbl, struct limiter_cfg *rl)
{
    toml_datum_t d;

    d = toml_int_in(tbl, "packet_count");
    if (d.ok)
        rl->tokens_count = d.u.i;

    d = toml_int_in(tbl, "period");
    if (d.ok && rl->tokens_count > 0)
        rl->tokens_per_ns = ((rl->tokens_count / d.u.i) << 30) / NS_PER_SEC;
}

static void parse_str(toml_table_t *tbl, const char *key,
                      char *dst, size_t dst_size)
{
    toml_datum_t d = toml_string_in(tbl, key);
    if (d.ok)
    {
        snprintf(dst, dst_size, "%s", d.u.s);
        free(d.u.s);
    }
}

int parse_cidr(const char *cidr, __u32 *addr, __u8 *net, __u8 *invert)
{
    char ip_str[INET_ADDRSTRLEN];
    int prefix;

    if (*cidr == '!')
    {
        *invert = 1;
        cidr++;
    }
    else
    {
        *invert = 0;
    }

    const char *slash = strchr(cidr, '/');
    if (!slash)
        return -1;

    size_t ip_len = slash - cidr;
    if (ip_len >= sizeof(ip_str))
        return -1;

    strncpy(ip_str, cidr, ip_len);
    ip_str[ip_len] = '\0';

    prefix = atoi(slash + 1);
    if (prefix < 0 || prefix > 32)
        return -1;

    struct in_addr in;
    if (inet_pton(AF_INET, ip_str, &in) != 1)
        return -1;

    *addr = ntohl(in.s_addr);
    *net = (__u8)prefix;

    return 0;
}

int parse_actions(char *c)
{
    if (!strcmp(c, "PASS"))
        return op_pass;
    else if (!strcmp(c, "DROP"))
        return op_drop;
    else if (!strcmp(c, "CONTINUE"))
        return op_continue;
    else
        return op_def;
}

int toml_parse_config(const char *path, TomlConfig *cfg)
{
    FILE *fp = fopen(path, "r");
    if (!fp)
    {
        perror("fopen");
        return -1;
    }

    char errbuf[256];
    toml_table_t *root = toml_parse_file(fp, errbuf, sizeof(errbuf));
    fclose(fp);
    if (!root)
    {
        fprintf(stderr, "TOML parse error: %s\n", errbuf);
        return -1;
    }

    toml_table_t *sth = toml_table_in(root, "stateless_hosts_filter");
    if (sth)
    {
        toml_datum_t d = toml_int_in(sth, "known_mode");
        if (d.ok)
        {
            cfg->stateless_hosts_filter.known_mode = d.u.i;
        }

        d = toml_int_in(sth, "malicious_mode");
        if (d.ok)
        {
            cfg->stateless_hosts_filter.malicious_mode = d.u.i;
        }
    }

    toml_table_t *rl = toml_table_in(root, "rate_limit");
    if (rl)
    {
        toml_table_t *sec;
        if ((sec = toml_table_in(rl, "source")))
            parse_rate_limit_section(sec, &cfg->rate_limit.src_cfg);
        if ((sec = toml_table_in(rl, "destination")))
            parse_rate_limit_section(sec, &cfg->rate_limit.dst_cfg);
        if ((sec = toml_table_in(rl, "instance")))
            parse_rate_limit_section(sec, &cfg->rate_limit.ins_cfg);
    }

    toml_table_t *rules = toml_table_in(root, "rules");
    if (!rules)
    {
        fprintf(stderr, "TOML parse not found protocol rules table\n");
        toml_free(root);
        return -1;
    }

    toml_table_t *rules_def = toml_table_in(rules, "default");
    if (!rules_def)
    {
        fprintf(stderr, "TOML parse not found protocol rules default table\n");
        toml_free(root);
        return -1;
    }

    char action[32] = {0};
    parse_str(rules_def, "ethernet", action, sizeof(action));
    cfg->protocol_default.ethernet = parse_actions(action);
    parse_str(rules_def, "ipv4", action, sizeof(action));
    cfg->protocol_default.ipv4 = parse_actions(action);

    toml_table_t *eth = toml_table_in(rules, "eth");
    if (!eth)
    {
        fprintf(stderr, "TOML parse not found ethernet rules table\n");
        toml_free(root);
        return -1;
    }

    toml_array_t *eth_rules = toml_array_in(eth, "rules");
    if (eth_rules)
    {
        int n = toml_array_nelem(eth_rules);
        cfg->eth_rules = calloc(n, sizeof(EthRule));
        cfg->eth_rules_count = n;

        if (!cfg->eth_rules)
        {
            fprintf(stderr, "calloc failed for eth_rules\n");
            toml_free(root);
            return -1;
        }

        for (int i = 0; i < n; i++)
        {
            EthRule *p = &cfg->eth_rules[i];

            toml_array_t *eth_rule = toml_array_at(eth_rules, i);
            if (eth_rule)
            {
                toml_datum_t d = toml_string_at(eth_rule, 0);
                if (d.ok)
                {
                    p->ether_type = parse_eth_protocol(d.u.s);
                    free(d.u.s);
                }

                d = toml_string_at(eth_rule, 1);
                if (d.ok)
                {
                    p->action = parse_actions(d.u.s);
                    free(d.u.s);
                }
            }
        }
    }

    toml_table_t *ipv4 = toml_table_in(rules, "ipv4");
    if (!ipv4)
    {
        fprintf(stderr, "TOML parse not found ipv4 rules table\n");
        toml_free(root);
        return -1;
    }

    toml_array_t *ipv4_rules = toml_array_in(ipv4, "rules");
    if (ipv4_rules)
    {
        int n = toml_array_nelem(ipv4_rules);
        cfg->ipv4_rules = calloc(n, sizeof(IPv4Rule));
        cfg->ipv4_rules_count = n;

        if (!cfg->ipv4_rules)
        {
            fprintf(stderr, "calloc failed for ipv4_rules\n");
            toml_free(root);
            return -1;
        }

        for (int i = 0; i < n; i++)
        {
            IPv4Rule *p = &cfg->ipv4_rules[i];

            toml_array_t *ipv4_rule = toml_array_at(ipv4_rules, i);
            if (ipv4_rule)
            {
                toml_datum_t d = toml_string_at(ipv4_rule, 0);
                if (d.ok)
                {
                    p->protocol = parse_ip_protocol(d.u.s);
                    free(d.u.s);
                }

                d = toml_string_at(ipv4_rule, 1);
                if (d.ok)
                {
                    if (!strcmp(d.u.s, "ANY"))
                    {
                        p->saddr = 0;
                        p->sprefix = 0;
                    }
                    else
                    {
                        __u32 addr;
                        __u8 prefix, invert;
                        if (!parse_cidr(d.u.s, &addr, &prefix, &invert))
                        {
                            p->saddr = addr;
                            p->sprefix = prefix;
                            p->saddr_invert = invert;
                        }
                    }
                    free(d.u.s);
                }

                d = toml_string_at(ipv4_rule, 2);
                if (d.ok)
                {
                    if (!strcmp(d.u.s, "ANY"))
                    {
                        p->daddr = 0;
                        p->dprefix = 0;
                    }
                    else
                    {
                        __u32 addr;
                        __u8 prefix, invert;
                        if (!parse_cidr(d.u.s, &addr, &prefix, &invert))
                        {
                            p->daddr = addr;
                            p->dprefix = prefix;
                            p->daddr_invert = invert;
                        }
                    }
                    free(d.u.s);
                }

                d = toml_int_at(ipv4_rule, 3);
                if (d.ok)
                {
                    p->sport = d.u.i;
                }

                d = toml_int_at(ipv4_rule, 4);
                if (d.ok)
                {
                    p->dport = d.u.i;
                }

                d = toml_string_at(ipv4_rule, 5);
                if (d.ok)
                {
                    p->action = parse_actions(d.u.s);
                    free(d.u.s);
                }
            }
        }
    }

    toml_free(root);
    return 0;
}

/* ------------------------------------------------------------------ */

int parse_config(const char *path, struct app_config *cfg)
{
    TomlConfig toml_cfg = {0};

    if (toml_parse_config(path, &toml_cfg))
    {
        perror("toml_parse_config");
        return -1;
    }

    if (toml_cfg.stateless_hosts_filter.known_mode)
        cfg->stateless_mode |= STATELESS_KNOWN_MODE;
    if (toml_cfg.stateless_hosts_filter.malicious_mode)
        cfg->stateless_mode |= STATELESS_MALICIOUS_MODE;

    cfg->rate_limit = toml_cfg.rate_limit;
    if (cfg->rate_limit.src_cfg.tokens_count)
        cfg->rate_limit.mode |= RL_SRC;

    if (cfg->rate_limit.dst_cfg.tokens_count)
        cfg->rate_limit.mode |= RL_DST;

    if (cfg->rate_limit.ins_cfg.tokens_count)
        cfg->rate_limit.mode |= RL_INS;

    cfg->eth_proto_default_action = toml_cfg.protocol_default.ethernet;
    cfg->ipv4_proto_default_action = toml_cfg.protocol_default.ipv4;

    for (int i = 0; i < toml_cfg.eth_rules_count; i++)
    {
        cfg->eth_protocol_actions[toml_cfg.eth_rules[i].ether_type] =
            toml_cfg.eth_rules[i].action;
    }

    for (int i = 0; i < toml_cfg.ipv4_rules_count; i++)
    {
        struct addr_prefix saddr =
            {
                .addr = toml_cfg.ipv4_rules[i].saddr,
                .prefix = toml_cfg.ipv4_rules[i].sprefix,
            };
        struct addr_prefix daddr =
            {
                .addr = toml_cfg.ipv4_rules[i].daddr,
                .prefix = toml_cfg.ipv4_rules[i].dprefix,
            };
        struct rule ppa = {
            .proto = toml_cfg.ipv4_rules[i].protocol,
            .action = toml_cfg.ipv4_rules[i].action,
            .saddr = saddr,
            .daddr = daddr,
            .sport = toml_cfg.ipv4_rules[i].sport,
            .dport = toml_cfg.ipv4_rules[i].dport,
            .inv_proto = toml_cfg.ipv4_rules[i].protocol_invert,
            .inv_saddr = toml_cfg.ipv4_rules[i].saddr_invert,
            .inv_daddr = toml_cfg.ipv4_rules[i].daddr_invert,
            .inv_sport = toml_cfg.ipv4_rules[i].sport_invert,
            .inv_dport = toml_cfg.ipv4_rules[i].dport_invert,
        };

        cfg->ipv4_rules[i] = ppa;
    }

    free(toml_cfg.eth_rules);
    free(toml_cfg.ipv4_rules);

    return 0;
}