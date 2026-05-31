#ifndef MAP_H
#define MAP_H

#include "app_config.h"
#include "firewall.skel.h"

#define BPFFS_DATA_MAP BPFFS_MAPS "/firewall_data"
#define BPFFS_KNOWN_HOSTS_MAP BPFFS_MAPS "/stateless_known_hosts"
#define BPFFS_MALICIOUS_HOSTS_MAP BPFFS_MAPS "/stateless_malicious_hosts"

int initial_maps(struct firewall *skel, struct app_config *cfg);
int reload_maps(struct app_config *cfg);
int reload_hosts_maps(const char *map_path, struct lpm_trie_key hosts[MAX_STATELESS_HOSTS]);

#endif