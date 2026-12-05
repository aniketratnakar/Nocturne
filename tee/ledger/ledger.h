/* SPDX-License-Identifier: LicenseRef-Proprietary */
/* Copyright (c) 2026 Aniket Ratnakar. All rights reserved. */
/*
 * Nocturne privacy ledger -- portable core (no TEE, no crypto, no malloc).
 *
 * This file is compiled twice:
 *   - into the OP-TEE trusted application (tee/ta), where state lives in
 *     RPMB-backed secure storage and signatures are ECDSA-P256;
 *   - on the build host, for unit tests (tee/ledger/test_ledger.c) and for a
 *     byte-for-byte cross-check against the Python twin (python/nocturne/tz_ledger.py).
 *
 * The ledger implements an individual Renyi-DP filter (Feldman & Zrnic 2021):
 * a round is accepted only if  spent[a*] + cost[a*] <= budget  at the
 * pre-registered order a*. Costs are integers in micro-RDP units (1e-6) and
 * are rounded *up* by the issuer, so integer arithmetic never under-charges.
 */
#ifndef NOCTURNE_LEDGER_H
#define NOCTURNE_LEDGER_H

#include <stddef.h>
#include <stdint.h>

#define NOCT_N_ORDERS 17
#define NOCT_CFG_SIZE 224
#define NOCT_RCPT_SIZE 104
#define NOCT_STATE_SIZE (8 + 4 + 4 + 8 + 8 + 8 * NOCT_N_ORDERS)

/* Renyi orders, must match python/nocturne/dp.py ORDERS */
extern const uint32_t noct_orders[NOCT_N_ORDERS];

typedef struct {
	uint64_t round_seq;
	uint8_t round_id[32];
	uint8_t model_hash[32];
	uint64_t cost_micro[NOCT_N_ORDERS];
} noct_round_cfg;

typedef struct {
	uint32_t order_index;
	uint32_t provisioned;
	uint64_t budget_micro;
	uint64_t last_seq;
	uint64_t spent_micro[NOCT_N_ORDERS];
} noct_ledger_state;

typedef enum {
	NOCT_OK = 0,
	NOCT_ERR_FORMAT = 1,
	NOCT_ERR_REPLAY = 2,
	NOCT_ERR_BUDGET = 3,
	NOCT_ERR_OVERFLOW = 4,
	NOCT_ERR_PARAM = 5,
	NOCT_ERR_STATE = 6,
} noct_status;

noct_status noct_cfg_parse(const uint8_t *buf, size_t len, noct_round_cfg *out);
void noct_cfg_encode(const noct_round_cfg *cfg, uint8_t out[NOCT_CFG_SIZE]);

noct_status noct_ledger_init(noct_ledger_state *st, uint32_t order_index, uint64_t budget_micro);

/* Pure check: would this round be accepted? */
noct_status noct_ledger_check(const noct_ledger_state *st, const noct_round_cfg *cfg);

/* Check and apply. On error the state is unchanged. */
noct_status noct_ledger_commit(noct_ledger_state *st, const noct_round_cfg *cfg);

/* Receipt bytes (to be signed by the TA's device key). Call after commit. */
void noct_receipt_encode(const noct_ledger_state *st, const noct_round_cfg *cfg,
			 const uint8_t update_hash[32], uint8_t out[NOCT_RCPT_SIZE]);

/* Fixed little-endian (de)serialisation of the persistent state. */
void noct_state_encode(const noct_ledger_state *st, uint8_t out[NOCT_STATE_SIZE]);
noct_status noct_state_decode(const uint8_t *buf, size_t len, noct_ledger_state *st);

#endif
