/* SPDX-License-Identifier: LicenseRef-Proprietary */
/* Copyright (c) 2026 Aniket Ratnakar. All rights reserved. */
/*
 * Lunashard privacy ledger -- portable core (no TEE, no crypto, no malloc).
 *
 * This file is compiled twice:
 *   - into the OP-TEE trusted application (tee/ta), where state lives in
 *     RPMB-backed secure storage and signatures are ECDSA-P256;
 *   - on the build host, for unit tests (tee/ledger/test_ledger.c) and for a
 *     byte-for-byte cross-check against the Python twin (python/lunashard/tz_ledger.py).
 *
 * The ledger implements an individual Renyi-DP filter (Feldman & Zrnic 2021):
 * a round is accepted only if  spent[a*] + cost[a*] <= budget  at the
 * pre-registered order a*. Costs are integers in micro-RDP units (1e-6) and
 * are rounded *up* by the issuer, so integer arithmetic never under-charges.
 */
#ifndef LUNASHARD_LEDGER_H
#define LUNASHARD_LEDGER_H

#include <stddef.h>
#include <stdint.h>

#define LUNA_N_ORDERS 17
#define LUNA_CFG_SIZE 224
#define LUNA_RCPT_SIZE 104
#define LUNA_STATE_SIZE (8 + 4 + 4 + 8 + 8 + 8 * LUNA_N_ORDERS)

/* Renyi orders, must match python/lunashard/dp.py ORDERS */
extern const uint32_t luna_orders[LUNA_N_ORDERS];

typedef struct {
	uint64_t round_seq;
	uint8_t round_id[32];
	uint8_t model_hash[32];
	uint64_t cost_micro[LUNA_N_ORDERS];
} luna_round_cfg;

typedef struct {
	uint32_t order_index;
	uint32_t provisioned;
	uint64_t budget_micro;
	uint64_t last_seq;
	uint64_t spent_micro[LUNA_N_ORDERS];
} luna_ledger_state;

typedef enum {
	LUNA_OK = 0,
	LUNA_ERR_FORMAT = 1,
	LUNA_ERR_REPLAY = 2,
	LUNA_ERR_BUDGET = 3,
	LUNA_ERR_OVERFLOW = 4,
	LUNA_ERR_PARAM = 5,
	LUNA_ERR_STATE = 6,
} luna_status;

luna_status luna_cfg_parse(const uint8_t *buf, size_t len, luna_round_cfg *out);
void luna_cfg_encode(const luna_round_cfg *cfg, uint8_t out[LUNA_CFG_SIZE]);

luna_status luna_ledger_init(luna_ledger_state *st, uint32_t order_index, uint64_t budget_micro);

/* Pure check: would this round be accepted? */
luna_status luna_ledger_check(const luna_ledger_state *st, const luna_round_cfg *cfg);

/* Check and apply. On error the state is unchanged. */
luna_status luna_ledger_commit(luna_ledger_state *st, const luna_round_cfg *cfg);

/* Receipt bytes (to be signed by the TA's device key). Call after commit. */
void luna_receipt_encode(const luna_ledger_state *st, const luna_round_cfg *cfg,
			 const uint8_t update_hash[32], uint8_t out[LUNA_RCPT_SIZE]);

/* Fixed little-endian (de)serialisation of the persistent state. */
void luna_state_encode(const luna_ledger_state *st, uint8_t out[LUNA_STATE_SIZE]);
luna_status luna_state_decode(const uint8_t *buf, size_t len, luna_ledger_state *st);

#endif
