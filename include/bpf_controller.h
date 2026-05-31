#ifndef BPF_CONTROLLER_H
#define BPF_CONTROLLER_H

#include "firewall.skel.h"

#define BPFFS_ROOT "/sys/fs/bpf"
#define BPFFS_DIR BPFFS_ROOT "/buckler"
#define BPFFS_PROG BPFFS_DIR "/prog"
#define BPFFS_MAPS BPFFS_DIR "/maps"
#define BPFFS_LINK BPFFS_DIR "/link_"

int attach(struct firewall *skel, int ifindex);
int detach(struct firewall *skel);

#endif