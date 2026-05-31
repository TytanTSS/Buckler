#include "proto_parser.h"
#include <string.h>
#include <linux/types.h>

typedef struct
{
    const char *name;
    __u16 value;
} ProtoEntry;

static const ProtoEntry eth_proto_table[] = {
    {"loop", 0x0060},
    {"pup", 0x0200},
    {"pupat", 0x0201},
    {"tsn", 0x22F0},
    {"erspan2", 0x22EB},
    {"ipv4", 0x0800},
    {"x25", 0x0805},
    {"arp", 0x0806},
    {"bpq", 0x08FF},
    {"ieeepup", 0x0a00},
    {"ieeepupat", 0x0a01},
    {"batman", 0x4305},
    {"dec", 0x6000},
    {"dnadl", 0x6001},
    {"dnarc", 0x6002},
    {"dnart", 0x6003},
    {"lat", 0x6004},
    {"diag", 0x6005},
    {"cust", 0x6006},
    {"sca", 0x6007},
    {"teb", 0x6558},
    {"rarp", 0x8035},
    {"atalk", 0x809B},
    {"aarp", 0x80F3},
    {"8021q", 0x8100},
    {"erspan", 0x88BE},
    {"ipx", 0x8137},
    {"ipv6", 0x86DD},
    {"pause", 0x8808},
    {"slow", 0x8809},
    {"wccp", 0x883E},
    {"mplsuc", 0x8847},
    {"mplsmc", 0x8848},
    {"atmmpoa", 0x884c},
    {"pppdisc", 0x8863},
    {"pppsec", 0x8864},
    {"linkctl", 0x886c},
    {"atmfate", 0x8884},
    {"pae", 0x888E},
    {"profinet", 0x8892},
    {"realtek", 0x8899},
    {"aoe", 0x88A2},
    {"athercat", 0x88A4},
    {"8021ad", 0x88A8},
    {"802ex1", 0x88B5},
    {"preauth", 0x88C7},
    {"tipc", 0x88CA},
    {"lldp", 0x88CC},
    {"mrp", 0x88E3},
    {"macsec", 0x88E5},
    {"8021ah", 0x88E7},
    {"mvrp", 0x88F5},
    {"1588", 0x88F7},
    {"ncsi", 0x88F8},
    {"prp", 0x88FB},
    {"cfm", 0x8902},
    {"fcoe", 0x8906},
    {"iboe", 0x8915},
    {"tdls", 0x890D},
    {"fip", 0x8914},
    {"80221", 0x8917},
    {"hsr", 0x892F},
    {"nsh", 0x894F},
    {"loopback", 0x9000},
    {"qinq1", 0x9100},
    {"qinq2", 0x9200},
    {"qinq3", 0x9300},
    {"dsa8021q", 0xDADB},
    {"dsaa5psw", 0xE001},
    {"ife", 0xED3E},
    {"afiucv", 0xFBFB},
    {NULL, -1},
};

static const ProtoEntry ip_proto_table[] = {
    {"ip", 0},
    {"icmp", 1},
    {"igmp", 2},
    {"ipip", 4},
    {"tcp", 6},
    {"egp", 8},
    {"pup", 12},
    {"udp", 17},
    {"idp", 22},
    {"tp", 29},
    {"dccp", 33},
    {"ipv6", 41},
    {"rsvp", 46},
    {"gre", 47},
    {"esp", 50},
    {"ah", 51},
    {"mtp", 92},
    {"beetph", 94},
    {"encap", 98},
    {"pim", 103},
    {"comp", 108},
    {"l2tp", 115},
    {"sctp", 132},
    {"udplite", 136},
    {"mpls", 137},
    {"ethernet", 143},
    {"raw", 255},
    {"smc", 256},
    {"mptcp", 262},
    {NULL, -1},
};

int parse_ip_protocol(const char *s)
{
    for (int i = 0; ip_proto_table[i].name != NULL; i++)
    {
        if (strcmp(s, ip_proto_table[i].name) == 0)
            return ip_proto_table[i].value;
    }
    return -1;
}

int parse_eth_protocol(const char *s)
{
    for (int i = 0; eth_proto_table[i].name != NULL; i++)
    {
        if (strcmp(s, eth_proto_table[i].name) == 0)
            return (int)eth_proto_table[i].value;
    }
    return -1;
}