#ifndef APP_CONFIG_H
#define APP_CONFIG_H

#include "shared.h"
#include <linux/types.h>
#include <arpa/inet.h>
#include <string.h>

struct app_config
{
    struct rate_limit_cfg rate_limit;
    __u8 eth_protocol_actions[MAX_ETH_PROTOCOL];
    __u8 eth_proto_default_action;
    __u8 ipv4_proto_default_action;
    struct rule ipv4_rules[MAX_IPV4_RULES];
    __u8 stateless_mode;
};

struct protocol_action
{
    char *protocol;
    char *action;
};

int parse_config(const char *path, struct app_config *cfg);

#endif