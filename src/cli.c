#include <bpf/libbpf.h>
#include <net/if.h>
#include <stdio.h>

#include "shared.h"
#include "firewall.skel.h"
#include "app_config.h"
#include "map.h"
#include "csv.h"
#include "bpf_controller.h"

#define CONFIG_PATH "/etc/buckler/config.toml"
#define KNOWN_HOSTS_PATH "/etc/buckler/known_hosts.csv"
#define MALICIOUS_HOSTS_PATH "/etc/buckler/malicious_hosts.csv"

void hosts(struct app_config *cfg, __u8 load)
{
    struct lpm_trie_key *hosts = calloc(MAX_STATELESS_HOSTS, sizeof(struct lpm_trie_key));
    if (!hosts)
    {
        fprintf(stderr, "Failed to allocate hosts buffer\n");
        return;
    }

    if (cfg->stateless_mode & STATELESS_KNOWN_MODE)
    {
        memset(hosts, 0, MAX_STATELESS_HOSTS * sizeof(struct lpm_trie_key));
        if (parse_hosts(KNOWN_HOSTS_PATH, hosts))
        {
            fprintf(stderr, "Failed parse known hosts file\n");
        }
        else if (load)
        {
            if (reload_hosts_maps(BPFFS_KNOWN_HOSTS_MAP, hosts))
                fprintf(stderr, "Failed reload known hosts map\n");
        }
    }

    if (cfg->stateless_mode & STATELESS_MALICIOUS_MODE)
    {
        memset(hosts, 0, MAX_STATELESS_HOSTS * sizeof(struct lpm_trie_key));
        if (parse_hosts(MALICIOUS_HOSTS_PATH, hosts))
        {
            fprintf(stderr, "Failed parse malicious hosts file\n");
        }
        else if (load)
        {
            if (reload_hosts_maps(BPFFS_MALICIOUS_HOSTS_MAP, hosts))
                fprintf(stderr, "Failed reload malicious hosts map\n");
        }
    }

    free(hosts);
}

int handle_validate()
{
    struct app_config cfg = {0};

    if (parse_config(CONFIG_PATH, &cfg))
    {
        fprintf(stderr, "Failed parse config\n");
        return -1;
    }
    fprintf(stdout, "The configuration is being processed successfully\n");
    hosts(&cfg, 0);
    return 0;
}

int preload(struct firewall **skel, struct app_config *cfg, __u8 map_init)
{
    struct bpf_object_open_opts opts =
        {
            .sz = sizeof(opts),
            .pin_root_path = BPFFS_DIR,
        };

    *skel = firewall__open_opts(&opts);
    if (!skel)
    {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return -1;
    }

    if (map_init)
    {
        if (initial_maps(*skel, cfg))
        {
            fprintf(stderr, "Failed to load BPF maps\n");
            return -1;
        }
    }

    if (firewall__load(*skel))
    {
        fprintf(stderr, "Failed to load BPF program\n");
        return -1;
    }

    return 0;
}

int postload(struct firewall *skel)
{
    firewall__destroy(skel);

    return 0;
}

int handle_start(int iflen, int *ifindex, struct firewall *skel)
{
    struct app_config cfg = {0};
    if (parse_config(CONFIG_PATH, &cfg))
    {
        fprintf(stderr, "Failed parse config\n");
        return -1;
    }

    if (preload(&skel, &cfg, 1))
    {
        fprintf(stderr, "Failed preload stage\n");
        return -1;
    }

    bpf_program__set_log_level(skel->progs.packet_filter, 2);

    for (int i = 0; i < iflen; i++)
    {
        if (ifindex[i] == 0)
        {
            continue;
        }
        if (attach(skel, ifindex[i]))
        {
            return -1;
        }
    }

    hosts(&cfg, 1);

    if (postload(skel))
    {
        fprintf(stderr, "Failed postload stage\n");
        return -1;
    }

    fprintf(stdout, "Success start\n");

    return 0;
}

int handle_stop(struct firewall *skel)
{
    struct app_config cfg = {0};
    if (preload(&skel, &cfg, 0))
    {
        fprintf(stderr, "Failed preload stage\n");
        return -1;
    }

    if (detach(skel))
    {
        fprintf(stderr, "Failed detach skeleton\n");
        return -1;
    }

    if (postload(skel))
    {
        fprintf(stderr, "Failed postload stage\n");
        return -1;
    }

    return 0;
}

int handle_reload()
{
    struct app_config cfg = {0};
    if (parse_config(CONFIG_PATH, &cfg))
    {
        fprintf(stderr, "Failed parse config\n");
        return -1;
    }

    if (reload_maps(&cfg))
    {
        fprintf(stderr, "Failed reloading map\n");
        return -1;
    }

    hosts(&cfg, 1);

    return -1;
}

static int libbpf_print_fn(enum libbpf_print_level level __attribute__((unused)),
                           const char *format,
                           va_list args)
{
    return vfprintf(stderr, format, args);
}

int main(int argc, char **argv)
{
    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    libbpf_set_print(libbpf_print_fn);

    if (argc < 2)
    {
        fprintf(
            stderr,
            "Usage: %s <validate/start/reload/stop>\n",
            argv[0]);
        return 1;
    }

    const char *cmd = argv[1];

    if (!strcmp(cmd, "validate"))
    {
        return handle_validate();
    }

    if (!strcmp(cmd, "reload"))
    {
        return handle_reload();
    }

    struct firewall *skel = {0};

    if (argc < 2)
    {
        fprintf(stderr, "Usage: %s start <iface>...", argv[0]);
        return 1;
    }

    int iflen = argc - 2;
    int *ifindex = calloc(iflen, sizeof(int));
    for (int i = 0; i < iflen; i++)
    {
        const char *ifname = argv[i + 2];

        ifindex[i] = if_nametoindex(ifname);
        if (!ifindex[i])
        {
            fprintf(stderr, "unknown interface %s\n", ifname);
            return 1;
        }
    }

    if (!strcmp(cmd, "start"))
    {
        return handle_start(iflen, ifindex, skel);
    }
    if (!strcmp(cmd, "stop"))
    {
        return handle_stop(skel);
    }
}