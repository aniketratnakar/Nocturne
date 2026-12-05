// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) 2026 Aniket Ratnakar. All rights reserved.
/* Host unit tests for the ledger core:  make -C tee/ledger test */
#include <stdio.h>
#include <string.h>

#include "ledger.h"

static int failures;

#define CHECK(c)                                                              \
	do {                                                                  \
		if (!(c)) {                                                   \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++;                                           \
		}                                                             \
	} while (0)

static luna_round_cfg mkcfg(uint64_t seq, uint64_t cost)
{
	luna_round_cfg c;
	size_t i;

	memset(&c, 0, sizeof(c));
	c.round_seq = seq;
	for (i = 0; i < 32; i++) {
		c.round_id[i] = (uint8_t)(seq + i);
		c.model_hash[i] = (uint8_t)(0xA0 + i);
	}
	for (i = 0; i < LUNA_N_ORDERS; i++)
		c.cost_micro[i] = cost * (i + 1);
	return c;
}

int main(void)
{
	luna_ledger_state st, st2;
	luna_round_cfg c, parsed;
	uint8_t buf[LUNA_CFG_SIZE], rc[LUNA_RCPT_SIZE], sb[LUNA_STATE_SIZE], h[32];

	CHECK(luna_ledger_init(&st, LUNA_N_ORDERS, 1) == LUNA_ERR_PARAM);
	CHECK(luna_ledger_init(&st, 2, 0) == LUNA_ERR_PARAM);
	CHECK(luna_ledger_init(&st, 2, 10000) == LUNA_OK); /* alpha* = 4, cost at idx2 = 3*cost */

	/* encode/parse round trip */
	c = mkcfg(1, 1000);
	luna_cfg_encode(&c, buf);
	CHECK(luna_cfg_parse(buf, sizeof(buf), &parsed) == LUNA_OK);
	CHECK(memcmp(&c, &parsed, sizeof(c)) == 0);
	buf[0] ^= 1;
	CHECK(luna_cfg_parse(buf, sizeof(buf), &parsed) == LUNA_ERR_FORMAT);
	CHECK(luna_cfg_parse(buf, sizeof(buf) - 1, &parsed) == LUNA_ERR_FORMAT);

	/* budget: 3000 per round at alpha*, budget 10000 -> exactly 3 rounds */
	CHECK(luna_ledger_commit(&st, &c) == LUNA_OK);
	c = mkcfg(2, 1000);
	CHECK(luna_ledger_commit(&st, &c) == LUNA_OK);
	CHECK(luna_ledger_commit(&st, &c) == LUNA_ERR_REPLAY);  /* same seq */
	c = mkcfg(1, 1000);
	CHECK(luna_ledger_commit(&st, &c) == LUNA_ERR_REPLAY);  /* older seq */
	c = mkcfg(7, 1000);
	CHECK(luna_ledger_commit(&st, &c) == LUNA_OK);          /* gaps are fine */
	CHECK(st.spent_micro[2] == 9000);
	c = mkcfg(8, 1000);
	st2 = st;
	CHECK(luna_ledger_commit(&st, &c) == LUNA_ERR_BUDGET);
	CHECK(memcmp(&st, &st2, sizeof(st)) == 0);              /* unchanged on error */
	c = mkcfg(8, 0);
	CHECK(luna_ledger_commit(&st, &c) == LUNA_ERR_FORMAT);  /* zero-cost round */

	/* overflow guard */
	st2 = st;
	st2.spent_micro[16] = UINT64_MAX - 5;
	c = mkcfg(9, 1);
	CHECK(luna_ledger_check(&st2, &c) == LUNA_ERR_OVERFLOW);

	/* receipt layout */
	memset(h, 0x5A, sizeof(h));
	c = mkcfg(7, 1000);
	luna_receipt_encode(&st, &c, h, rc);
	CHECK(memcmp(rc, "LUNARCPT", 8) == 0);
	CHECK(rc[8] == 7 && rc[9] == 0);
	CHECK(rc[48] == 0x5A && rc[79] == 0x5A);
	CHECK(rc[80] == (9000 & 0xff) && rc[81] == (9000 >> 8));
	CHECK(rc[96] == 2);

	/* state round trip */
	luna_state_encode(&st, sb);
	CHECK(luna_state_decode(sb, sizeof(sb), &st2) == LUNA_OK);
	CHECK(memcmp(&st, &st2, sizeof(st)) == 0);
	sb[8] = LUNA_N_ORDERS;
	CHECK(luna_state_decode(sb, sizeof(sb), &st2) == LUNA_ERR_FORMAT);

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("ledger: all tests passed\n");
	return 0;
}
