#include "shared.h"
#include "bpf_controller.h"
#include "firewall.skel.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#include <linux/if_link.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>

static int ensure_bpffs(void)
{
    struct stat st;
    if (stat(BPFFS_ROOT, &st) != 0)
    {
        fprintf(stderr, "bpffs not mounted at %s (try: mount -t bpf bpf %s)\n",
                BPFFS_ROOT, BPFFS_ROOT);
        return -1;
    }
    if (mkdir(BPFFS_DIR, 0755) != 0 && errno != EEXIST)
    {
        fprintf(stderr, "mkdir %s: %s\n", BPFFS_DIR, strerror(errno));
        return -1;
    }
    if (mkdir(BPFFS_MAPS, 0755) != 0 && errno != EEXIST)
    {
        fprintf(stderr, "mkdir %s: %s\n", BPFFS_MAPS, strerror(errno));
        return -1;
    }
    return 0;
}

static int is_first_attach(void)
{
    struct stat st;
    return stat(BPFFS_PROG, &st) != 0;
}

int attach(struct firewall *skel, int ifindex)
{
    if (ensure_bpffs() < 0)
    {
        fprintf(stderr, "Failed ensure BPF filesystem\n");
        return -1;
    }

    int prog_fd;

    if (is_first_attach())
    {
        if (bpf_object__pin_maps(skel->obj, BPFFS_MAPS))
        {
            fprintf(stderr, "Failed to pin maps\n");
            return -1;
        }

        prog_fd = bpf_program__fd(skel->progs.packet_filter);

        if (bpf_obj_pin(prog_fd, BPFFS_PROG))
        {
            fprintf(stderr, "Failed to pin program\n");
            return -1;
        }
    }
    else
    {
        struct bpf_map *map;
        bpf_object__for_each_map(map, skel->obj)
        {
            char pin_path[256];
            snprintf(pin_path, sizeof(pin_path), "%s/%s",
                     BPFFS_MAPS, bpf_map__name(map));

            for (int i = 0; pin_path[i] != '\0'; i++)
            {
                if (pin_path[i] == '.')
                {
                    pin_path[i] = '_';
                }
            }

            int existing_fd = bpf_obj_get(pin_path);
            if (existing_fd < 0)
            {
                fprintf(stderr, "Failed to get pinned map %s\n", pin_path);
                firewall__destroy(skel);
                return -1;
            }

            if (bpf_map__reuse_fd(map, existing_fd))
            {
                fprintf(stderr, "Failed to reuse map fd\n");
                close(existing_fd);
                firewall__destroy(skel);
                return -1;
            }
        }

        prog_fd = bpf_program__fd(skel->progs.packet_filter);
    }

    struct bpf_link *link = bpf_program__attach_xdp(
        skel->progs.packet_filter,
        ifindex);

    if (!link)
    {
        fprintf(stderr, "Failed to attach XDP to ifindex %d: %s\n",
                ifindex, strerror(errno));
        return -1;
    }

    char link_path[256];
    snprintf(link_path, sizeof(link_path), "%s%d", BPFFS_LINK, ifindex);

    if (bpf_link__pin(link, link_path))
    {
        fprintf(stderr, "Failed to pin link to %s\n", link_path);
        bpf_link__destroy(link);
        return -1;
    }

    bpf_link__destroy(link);

    fprintf(stdout, "Firewall successfully attached to ifindex %d\n", ifindex);
    return 0;
}

int detach(struct firewall *skel)
{
    DIR *dir = opendir(BPFFS_DIR);
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL)
    {
        if (strncmp(entry->d_name, "link_", 5) == 0)
        {
            char link_path[4096];
            sprintf(link_path, "%s/%s", BPFFS_DIR, entry->d_name);

            if (unlink(link_path))
            {
                fprintf(stderr, "Failed to unlink %s: %s\n",
                        link_path, strerror(errno));
                closedir(dir);
                return 1;
            }
        }
    }
    closedir(dir);

    if (bpf_object__unpin_maps(skel->obj, BPFFS_MAPS))
    {
        fprintf(stderr, "Failed unpin BPF maps");
        firewall__destroy(skel);
        return 1;
    }

    firewall__detach(skel);
    unlink(BPFFS_PROG);
    fprintf(stdout, "Success detach XDP program\n");
    return 0;
}