// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) 2026 Aniket Ratnakar. All rights reserved.
/*
 * Host-side driver used by the Python test-suite to check that the C ledger and
 * python/lunashard/tz_ledger.py agree byte for byte.
 *
 *   ledger_cli <order_index> <budget_micro> <update_hash_hex> <cfg_hex> [<cfg_hex> ...]
 *
 * For each config it prints one line: "OK <receipt_hex>" or "ERR <code>".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ledger.h"

static int unhex(const char *s, uint8_t *out, size_t n)
{
	size_t i;
	unsigned int v;

	if (strlen(s) != 2 * n)
		return -1;
	for (i = 0; i < n; i++) {
		if (sscanf(s + 2 * i, "%2x", &v) != 1)
			return -1;
		out[i] = (uint8_t)v;
	}
	return 0;
}

int main(int argc, char **argv)
{
	luna_ledger_state st;
	luna_round_cfg cfg;
	uint8_t h[32], buf[LUNA_CFG_SIZE], rc[LUNA_RCPT_SIZE];
	int i;
	size_t k;
	luna_status s;

	if (argc < 5)
		return 2;
	if (luna_ledger_init(&st, (uint32_t)strtoul(argv[1], NULL, 10), strtoull(argv[2], NULL, 10)) != LUNA_OK)
		return 3;
	if (unhex(argv[3], h, sizeof(h)))
		return 4;
	for (i = 4; i < argc; i++) {
		if (unhex(argv[i], buf, sizeof(buf)) || luna_cfg_parse(buf, sizeof(buf), &cfg) != LUNA_OK) {
			printf("ERR %d\n", LUNA_ERR_FORMAT);
			continue;
		}
		s = luna_ledger_commit(&st, &cfg);
		if (s != LUNA_OK) {
			printf("ERR %d\n", s);
			continue;
		}
		luna_receipt_encode(&st, &cfg, h, rc);
		printf("OK ");
		for (k = 0; k < sizeof(rc); k++)
			printf("%02x", rc[k]);
		printf("\n");
	}
	return 0;
}
