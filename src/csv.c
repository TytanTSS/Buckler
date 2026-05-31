#include "csv.h"
#include "shared.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <linux/types.h>
#include <arpa/inet.h>

#define MAX_LEN 18

int parse_prefix(const char *cidr, __u32 *addr, __u32 *net)
{
    char ip_str[INET_ADDRSTRLEN];
    int prefix;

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
    *net = (__u32)prefix;

    return 0;
}

int parse_hosts(const char *in_path, struct lpm_trie_key out[MAX_STATELESS_HOSTS])
{
    FILE *f = fopen(in_path, "r");
    if (!f)
    {
        perror("fopen");
        return 1;
    }

    int count = 0;
    char line[MAX_LEN];
    while (fgets(line, sizeof(line), f) && count < MAX_STATELESS_HOSTS)
    {
        line[strcspn(line, "\n")] = 0;

        __u32 addr, prefixlen;
        if (parse_prefix(line, &addr, &prefixlen))
        {
            fprintf(stderr, "Failed parse cidr: %s\n", line);
            continue;
        }

        int cnt = count++;
        out[cnt].addr = addr;
        out[cnt].prefixlen = prefixlen;
    }

    if (fclose(f))
    {
        perror("fclose");
        return 1;
    }

    return 0;
}