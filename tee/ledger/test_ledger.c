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

static noct_round_cfg mkcfg(uint64_t seq, uint64_t cost)
{
	noct_round_cfg c;
	size_t i;

	memset(&c, 0, sizeof(c));
	c.round_seq = seq;
	for (i = 0; i < 32; i++) {
		c.round_id[i] = (uint8_t)(seq + i);
		c.model_hash[i] = (uint8_t)(0xA0 + i);
	}
	for (i = 0; i < NOCT_N_ORDERS; i++)
		c.cost_micro[i] = cost * (i + 1);
	return c;
}

int main(void)
{
	noct_ledger_state st, st2;
	noct_round_cfg c, parsed;
	uint8_t buf[NOCT_CFG_SIZE], rc[NOCT_RCPT_SIZE], sb[NOCT_STATE_SIZE], h[32];

	CHECK(noct_ledger_init(&st, NOCT_N_ORDERS, 1) == NOCT_ERR_PARAM);
	CHECK(noct_ledger_init(&st, 2, 0) == NOCT_ERR_PARAM);
	CHECK(noct_ledger_init(&st, 2, 10000) == NOCT_OK); /* alpha* = 4, cost at idx2 = 3*cost */

	/* encode/parse round trip */
	c = mkcfg(1, 1000);
	noct_cfg_encode(&c, buf);
	CHECK(noct_cfg_parse(buf, sizeof(buf), &parsed) == NOCT_OK);
	CHECK(memcmp(&c, &parsed, sizeof(c)) == 0);
	buf[0] ^= 1;
	CHECK(noct_cfg_parse(buf, sizeof(buf), &parsed) == NOCT_ERR_FORMAT);
	CHECK(noct_cfg_parse(buf, sizeof(buf) - 1, &parsed) == NOCT_ERR_FORMAT);

	/* budget: 3000 per round at alpha*, budget 10000 -> exactly 3 rounds */
	CHECK(noct_ledger_commit(&st, &c) == NOCT_OK);
	c = mkcfg(2, 1000);
	CHECK(noct_ledger_commit(&st, &c) == NOCT_OK);
	CHECK(noct_ledger_commit(&st, &c) == NOCT_ERR_REPLAY);  /* same seq */
	c = mkcfg(1, 1000);
	CHECK(noct_ledger_commit(&st, &c) == NOCT_ERR_REPLAY);  /* older seq */
	c = mkcfg(7, 1000);
	CHECK(noct_ledger_commit(&st, &c) == NOCT_OK);          /* gaps are fine */
	CHECK(st.spent_micro[2] == 9000);
	c = mkcfg(8, 1000);
	st2 = st;
	CHECK(noct_ledger_commit(&st, &c) == NOCT_ERR_BUDGET);
	CHECK(memcmp(&st, &st2, sizeof(st)) == 0);              /* unchanged on error */
	c = mkcfg(8, 0);
	CHECK(noct_ledger_commit(&st, &c) == NOCT_ERR_FORMAT);  /* zero-cost round */

	/* overflow guard */
	st2 = st;
	st2.spent_micro[16] = UINT64_MAX - 5;
	c = mkcfg(9, 1);
	CHECK(noct_ledger_check(&st2, &c) == NOCT_ERR_OVERFLOW);

	/* receipt layout */
	memset(h, 0x5A, sizeof(h));
	c = mkcfg(7, 1000);
	noct_receipt_encode(&st, &c, h, rc);
	CHECK(memcmp(rc, "NOCTRCPT", 8) == 0);
	CHECK(rc[8] == 7 && rc[9] == 0);
	CHECK(rc[48] == 0x5A && rc[79] == 0x5A);
	CHECK(rc[80] == (9000 & 0xff) && rc[81] == (9000 >> 8));
	CHECK(rc[96] == 2);

	/* state round trip */
	noct_state_encode(&st, sb);
	CHECK(noct_state_decode(sb, sizeof(sb), &st2) == NOCT_OK);
	CHECK(memcmp(&st, &st2, sizeof(st)) == 0);
	sb[8] = NOCT_N_ORDERS;
	CHECK(noct_state_decode(sb, sizeof(sb), &st2) == NOCT_ERR_FORMAT);

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("ledger: all tests passed\n");
	return 0;
}
