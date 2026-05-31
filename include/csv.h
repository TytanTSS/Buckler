#ifndef CSV_H
#define CSV_H

#include "shared.h"

int parse_hosts(const char *in_path, struct lpm_trie_key out[MAX_STATELESS_HOSTS]);

#endif