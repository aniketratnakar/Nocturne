// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) 2026 Aniket Ratnakar. All rights reserved.
/*
 * Normal-world client for the Lunashard ledger TA (links against libteec).
 *
 * The host OS is untrusted in Lunashard's threat model: this program only
 * relays bytes. It cannot forge a receipt (no access to the TA key), cannot
 * replay one (round_seq is checked inside the TA), and cannot make the TA
 * charge an unsigned config. The worst it can do is deny service.
 *
 *   lunashard-ledger provision <server_pub.bin> <order_index> <budget_micro> <out_devpub.bin>
 *   lunashard-ledger pubkey    <out_devpub.bin>
 *   lunashard-ledger charge    <cfg.bin> <cfg.sig> <update.sha256> <out_receipt.bin>
 *   lunashard-ledger status
 *
 * In a deployment, the trainer guest VM sends CHARGE requests over virtio-vsock
 * to a small daemon that calls charge_once() below; see vm/README.md.
 */
#include <err.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tee_client_api.h>

#include "../ledger/ledger.h"
#include "../ta/include/lunashard_ta.h"

static size_t read_file(const char *path, uint8_t *buf, size_t cap)
{
	FILE *f = fopen(path, "rb");
	size_t n;

	if (!f)
		err(1, "open %s", path);
	n = fread(buf, 1, cap, f);
	fclose(f);
	return n;
}

static void write_file(const char *path, const uint8_t *buf, size_t n)
{
	FILE *f = fopen(path, "wb");

	if (!f || fwrite(buf, 1, n, f) != n)
		err(1, "write %s", path);
	fclose(f);
}

struct conn {
	TEEC_Context ctx;
	TEEC_Session sess;
};

static void open_ta(struct conn *c)
{
	TEEC_UUID uuid = LUNASHARD_TA_UUID;
	uint32_t origin;
	TEEC_Result r = TEEC_InitializeContext(NULL, &c->ctx);

	if (r != TEEC_SUCCESS)
		errx(1, "TEEC_InitializeContext: 0x%x", r);
	r = TEEC_OpenSession(&c->ctx, &c->sess, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
	if (r != TEEC_SUCCESS)
		errx(1, "TEEC_OpenSession: 0x%x origin 0x%x", r, origin);
}

static void close_ta(struct conn *c)
{
	TEEC_CloseSession(&c->sess);
	TEEC_FinalizeContext(&c->ctx);
}

static TEEC_Result invoke(struct conn *c, uint32_t cmd, TEEC_Operation *op)
{
	uint32_t origin;

	return TEEC_InvokeCommand(&c->sess, cmd, op, &origin);
}

static int charge_once(struct conn *c, const uint8_t cfg[LUNA_CFG_SIZE], const uint8_t sig[LUNA_SIG_SIZE],
		       const uint8_t hash[LUNA_HASH_SIZE], uint8_t out[LUNA_RCPT_SIZE + LUNA_SIG_SIZE])
{
	TEEC_Operation op;

	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT);
	op.params[0].tmpref.buffer = (void *)cfg;
	op.params[0].tmpref.size = LUNA_CFG_SIZE;
	op.params[1].tmpref.buffer = (void *)sig;
	op.params[1].tmpref.size = LUNA_SIG_SIZE;
	op.params[2].tmpref.buffer = (void *)hash;
	op.params[2].tmpref.size = LUNA_HASH_SIZE;
	op.params[3].tmpref.buffer = out;
	op.params[3].tmpref.size = LUNA_RCPT_SIZE + LUNA_SIG_SIZE;
	return (int)invoke(c, LUNA_CMD_CHARGE, &op);
}

int main(int argc, char **argv)
{
	struct conn c;
	TEEC_Operation op;
	TEEC_Result r;
	uint8_t a[512], b[512], h[64], out[512];

	if (argc < 2)
		errx(2, "usage: see source header");
	open_ta(&c);
	memset(&op, 0, sizeof(op));

	if (!strcmp(argv[1], "provision") && argc == 6) {
		uint64_t budget = strtoull(argv[4], NULL, 10);
		uint8_t le[8];
		int i;

		if (read_file(argv[2], a, sizeof(a)) != LUNA_PUBKEY_SIZE)
			errx(1, "server pubkey must be 64 bytes (X||Y)");
		for (i = 0; i < 8; i++)
			le[i] = (uint8_t)(budget >> (8 * i));
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_INPUT,
						 TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT);
		op.params[0].tmpref.buffer = a;
		op.params[0].tmpref.size = LUNA_PUBKEY_SIZE;
		op.params[1].value.a = (uint32_t)strtoul(argv[3], NULL, 10);
		op.params[2].tmpref.buffer = le;
		op.params[2].tmpref.size = 8;
		op.params[3].tmpref.buffer = out;
		op.params[3].tmpref.size = LUNA_PUBKEY_SIZE;
		r = invoke(&c, LUNA_CMD_PROVISION, &op);
		if (r != TEEC_SUCCESS)
			errx(1, "provision failed: 0x%x", r);
		write_file(argv[5], out, LUNA_PUBKEY_SIZE);
	} else if (!strcmp(argv[1], "pubkey") && argc == 3) {
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
		op.params[0].tmpref.buffer = out;
		op.params[0].tmpref.size = LUNA_PUBKEY_SIZE;
		r = invoke(&c, LUNA_CMD_GET_PUBKEY, &op);
		if (r != TEEC_SUCCESS)
			errx(1, "pubkey failed: 0x%x", r);
		write_file(argv[2], out, LUNA_PUBKEY_SIZE);
	} else if (!strcmp(argv[1], "charge") && argc == 6) {
		if (read_file(argv[2], a, sizeof(a)) != LUNA_CFG_SIZE ||
		    read_file(argv[3], b, sizeof(b)) != LUNA_SIG_SIZE ||
		    read_file(argv[4], h, sizeof(h)) != LUNA_HASH_SIZE)
			errx(1, "bad input sizes");
		r = (TEEC_Result)charge_once(&c, a, b, h, out);
		if (r == TEEC_ERROR_OVERFLOW)
			errx(3, "privacy budget exhausted; device must stop contributing");
		if (r != TEEC_SUCCESS)
			errx(1, "charge refused: 0x%x", r);
		write_file(argv[5], out, LUNA_RCPT_SIZE + LUNA_SIG_SIZE);
	} else if (!strcmp(argv[1], "status") && argc == 2) {
		luna_ledger_state st;

		op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
		op.params[0].tmpref.buffer = out;
		op.params[0].tmpref.size = LUNA_STATE_SIZE;
		r = invoke(&c, LUNA_CMD_STATUS, &op);
		if (r != TEEC_SUCCESS || luna_state_decode(out, LUNA_STATE_SIZE, &st) != LUNA_OK)
			errx(1, "status failed: 0x%x", r);
		printf("order alpha*=%u  budget=%.6f  spent=%.6f  last_seq=%llu\n", luna_orders[st.order_index],
		       st.budget_micro / 1e6, st.spent_micro[st.order_index] / 1e6, (unsigned long long)st.last_seq);
	} else {
		errx(2, "bad arguments");
	}
	close_ta(&c);
	return 0;
}
