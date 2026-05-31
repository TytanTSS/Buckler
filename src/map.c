#include "map.h"
#include "bpf_controller.h"
#include "shared.h"
#include "firewall.skel.h"
#include "app_config.h"

#include <unistd.h>
#include <bpf/bpf.h>

int initial_maps(
    struct firewall *skel,
    struct app_config *cfg)
{
    skel->data->stateless_mode = cfg->stateless_mode;
    skel->data->rl_cfg.src_cfg = cfg->rate_limit.src_cfg;
    skel->data->rl_cfg.dst_cfg = cfg->rate_limit.dst_cfg;
    skel->data->rl_cfg.ins_cfg = cfg->rate_limit.ins_cfg;

    skel->data->eth_protocol_def_action = cfg->eth_proto_default_action;
    skel->data->ipv4_protocol_def_action = cfg->ipv4_proto_default_action;

    for (int i = 0; i < MAX_ETH_PROTOCOL; i++)
        skel->data->eth_protocol_actions[i] = cfg->eth_protocol_actions[i];

    for (int i = 0; i < MAX_IPV4_RULES; i++)
        skel->data->ipv4_rules[i] = cfg->ipv4_rules[i];

    return 0;
}

int reload_hosts_maps(
    const char *map_path,
    struct lpm_trie_key keys[MAX_STATELESS_HOSTS])
{

    int map_fd = bpf_obj_get(map_path);

    for (int i = 0; i < MAX_STATELESS_HOSTS; i++)
    {
        __u8 v = 1;
        if (bpf_map_update_elem(map_fd, &keys[i], &v, BPF_ANY))
        {
            perror("bpf_map_update_elem");
            close(map_fd);
            return -1;
        }
    }

    close(map_fd);
    fprintf(stdout, "Success update host map: %s\n", map_path);
    return 0;
}

int reload_maps(
    struct app_config *cfg)
{
    int map_fd = bpf_obj_get(BPFFS_DATA_MAP);

    struct bpf_map_info info = {};
    __u32 info_len = sizeof(info);
    bpf_obj_get_info_by_fd(map_fd, &info, &info_len);
    if (info.value_size != sizeof(struct firewall__data))
    {
        fprintf(stderr, "map value_size=%u, struct size=%zu\n",
                info.value_size, sizeof(struct firewall__data));
        fprintf(stderr, "The size of the active structure for the section .data is different from the one you are downloading, restart daemon");
        return -1;
    }

    struct firewall__data fd =
        {
            .stateless_mode = cfg->stateless_mode,
            .rl_cfg.mode = cfg->rate_limit.mode,
            .rl_cfg.src_cfg = cfg->rate_limit.src_cfg,
            .rl_cfg.dst_cfg = cfg->rate_limit.dst_cfg,
            .rl_cfg.ins_cfg = cfg->rate_limit.ins_cfg,
            .eth_protocol_def_action = cfg->eth_proto_default_action,
            .ipv4_protocol_def_action = cfg->ipv4_proto_default_action,
        };

    for (int i = 0; i < MAX_ETH_PROTOCOL; i++)
        fd.eth_protocol_actions[i] = cfg->eth_protocol_actions[i];

    for (int i = 0; i < MAX_IPV4_RULES; i++)
        fd.ipv4_rules[i] = cfg->ipv4_rules[i];

    __u32 key = 0;
    if (bpf_map_update_elem(map_fd, &key, &fd, BPF_ANY))
    {
        perror("bpf_map_update_elem");
        close(map_fd);
        return -1;
    }

    close(map_fd);
    fprintf(stdout, "Success update maps\n");
    return 0;
}