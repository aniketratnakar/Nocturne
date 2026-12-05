// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) 2026 Aniket Ratnakar. All rights reserved.
#include "ledger.h"

#include <string.h>

const uint32_t luna_orders[LUNA_N_ORDERS] = {2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 48, 64};

static const uint8_t CFG_MAGIC[8] = {'L', 'U', 'N', 'A', 'R', 'C', 'F', 'G'};
static const uint8_t RCPT_MAGIC[8] = {'L', 'U', 'N', 'A', 'R', 'C', 'P', 'T'};
static const uint8_t STATE_MAGIC[8] = {'L', 'U', 'N', 'A', 'L', 'D', 'G', '1'};

static uint32_t rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t rd64(const uint8_t *p)
{
	return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32;
}

static void wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static void wr64(uint8_t *p, uint64_t v)
{
	wr32(p, (uint32_t)v);
	wr32(p + 4, (uint32_t)(v >> 32));
}

luna_status luna_cfg_parse(const uint8_t *b, size_t len, luna_round_cfg *out)
{
	size_t i;

	if (!b || !out || len != LUNA_CFG_SIZE)
		return LUNA_ERR_FORMAT;
	if (memcmp(b, CFG_MAGIC, 8) || rd32(b + 8) != 1 || rd32(b + 12) != LUNA_N_ORDERS)
		return LUNA_ERR_FORMAT;
	out->round_seq = rd64(b + 16);
	memcpy(out->round_id, b + 24, 32);
	memcpy(out->model_hash, b + 56, 32);
	for (i = 0; i < LUNA_N_ORDERS; i++)
		out->cost_micro[i] = rd64(b + 88 + 8 * i);
	return LUNA_OK;
}

void luna_cfg_encode(const luna_round_cfg *cfg, uint8_t out[LUNA_CFG_SIZE])
{
	size_t i;

	memcpy(out, CFG_MAGIC, 8);
	wr32(out + 8, 1);
	wr32(out + 12, LUNA_N_ORDERS);
	wr64(out + 16, cfg->round_seq);
	memcpy(out + 24, cfg->round_id, 32);
	memcpy(out + 56, cfg->model_hash, 32);
	for (i = 0; i < LUNA_N_ORDERS; i++)
		wr64(out + 88 + 8 * i, cfg->cost_micro[i]);
}

luna_status luna_ledger_init(luna_ledger_state *st, uint32_t order_index, uint64_t budget_micro)
{
	if (!st || order_index >= LUNA_N_ORDERS || budget_micro == 0)
		return LUNA_ERR_PARAM;
	memset(st, 0, sizeof(*st));
	st->order_index = order_index;
	st->budget_micro = budget_micro;
	st->provisioned = 1;
	return LUNA_OK;
}

luna_status luna_ledger_check(const luna_ledger_state *st, const luna_round_cfg *cfg)
{
	uint64_t spent, cost;
	size_t i;

	if (!st || !cfg || !st->provisioned || st->order_index >= LUNA_N_ORDERS)
		return LUNA_ERR_STATE;
	if (cfg->round_seq <= st->last_seq)
		return LUNA_ERR_REPLAY;
	for (i = 0; i < LUNA_N_ORDERS; i++)
		if (st->spent_micro[i] > UINT64_MAX - cfg->cost_micro[i])
			return LUNA_ERR_OVERFLOW;
	spent = st->spent_micro[st->order_index];
	cost = cfg->cost_micro[st->order_index];
	if (cost == 0)
		return LUNA_ERR_FORMAT; /* a DP round always costs something */
	if (spent + cost > st->budget_micro)
		return LUNA_ERR_BUDGET;
	return LUNA_OK;
}

luna_status luna_ledger_commit(luna_ledger_state *st, const luna_round_cfg *cfg)
{
	size_t i;
	luna_status s = luna_ledger_check(st, cfg);

	if (s != LUNA_OK)
		return s;
	st->last_seq = cfg->round_seq;
	for (i = 0; i < LUNA_N_ORDERS; i++)
		st->spent_micro[i] += cfg->cost_micro[i];
	return LUNA_OK;
}

void luna_receipt_encode(const luna_ledger_state *st, const luna_round_cfg *cfg,
			 const uint8_t update_hash[32], uint8_t out[LUNA_RCPT_SIZE])
{
	memcpy(out, RCPT_MAGIC, 8);
	wr64(out + 8, cfg->round_seq);
	memcpy(out + 16, cfg->round_id, 32);
	memcpy(out + 48, update_hash, 32);
	wr64(out + 80, st->spent_micro[st->order_index]);
	wr64(out + 88, st->budget_micro);
	wr32(out + 96, st->order_index);
	wr32(out + 100, 0);
}

void luna_state_encode(const luna_ledger_state *st, uint8_t out[LUNA_STATE_SIZE])
{
	size_t i;

	memcpy(out, STATE_MAGIC, 8);
	wr32(out + 8, st->order_index);
	wr32(out + 12, st->provisioned);
	wr64(out + 16, st->budget_micro);
	wr64(out + 24, st->last_seq);
	for (i = 0; i < LUNA_N_ORDERS; i++)
		wr64(out + 32 + 8 * i, st->spent_micro[i]);
}

luna_status luna_state_decode(const uint8_t *b, size_t len, luna_ledger_state *st)
{
	size_t i;

	if (!b || !st || len != LUNA_STATE_SIZE || memcmp(b, STATE_MAGIC, 8))
		return LUNA_ERR_FORMAT;
	st->order_index = rd32(b + 8);
	st->provisioned = rd32(b + 12);
	st->budget_micro = rd64(b + 16);
	st->last_seq = rd64(b + 24);
	for (i = 0; i < LUNA_N_ORDERS; i++)
		st->spent_micro[i] = rd64(b + 32 + 8 * i);
	if (st->order_index >= LUNA_N_ORDERS)
		return LUNA_ERR_FORMAT;
	return LUNA_OK;
}
