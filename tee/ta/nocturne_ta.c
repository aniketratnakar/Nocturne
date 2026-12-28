// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) 2026 Aniket Ratnakar. All rights reserved.
/*
 * Nocturne privacy-ledger Trusted Application for OP-TEE (GlobalPlatform TEE
 * Internal Core API). Runs at S-EL0 under OP-TEE OS (S-EL1), isolated from the
 * rich OS and from the training guest VM by TrustZone.
 *
 * Responsibilities (whitepaper §9.4):
 *   1. hold a device-unique ECDSA-P256 key that never leaves secure storage;
 *   2. verify the assimilator's signature on each RoundConfig;
 *   3. enforce strictly increasing round_seq (anti-replay, one vote per round);
 *   4. enforce the per-device Renyi filter on the privacy budget;
 *   5. commit the new state to (RPMB-backed) secure storage *before* signing
 *      a receipt binding (round_seq, round_id, H(update)).
 *
 * Storage: by default TEE_STORAGE_PRIVATE_RPMB so that re-flashing the
 * normal-world filesystem cannot roll back last_seq or spent[]. Build with
 * -DNOCT_STORAGE=TEE_STORAGE_PRIVATE_REE only for development boards without
 * an eMMC/UFS RPMB partition (rollback protection is then lost).
 */
#include <string.h>
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include "ledger.h"
#include "nocturne_ta.h"

#ifndef NOCT_STORAGE
#define NOCT_STORAGE TEE_STORAGE_PRIVATE_RPMB
#endif

/* GP 1.3 renamed the ECDSA algorithm IDs; accept both spellings. */
#if defined(TEE_ALG_ECDSA_SHA256)
#define NOCT_ALG_ECDSA TEE_ALG_ECDSA_SHA256
#else
#define NOCT_ALG_ECDSA TEE_ALG_ECDSA_P256
#endif

static const char STATE_ID[] = "nocturne.ledger.state.v1";
static const char KEY_ID[] = "nocturne.ledger.devkey.v1";

struct persisted {
	uint8_t ledger[NOCT_STATE_SIZE];
	uint8_t server_pub[NOCT_PUBKEY_SIZE];
};

/* ------------------------------------------------------------ storage */

static TEE_Result load_state(noct_ledger_state *st, uint8_t server_pub[NOCT_PUBKEY_SIZE])
{
	struct persisted p;
	TEE_ObjectHandle h = TEE_HANDLE_NULL;
	size_t n = 0;
	TEE_Result res;

	res = TEE_OpenPersistentObject(NOCT_STORAGE, STATE_ID, sizeof(STATE_ID) - 1,
				       TEE_DATA_FLAG_ACCESS_READ, &h);
	if (res != TEE_SUCCESS)
		return res;
	res = TEE_ReadObjectData(h, &p, sizeof(p), &n);
	TEE_CloseObject(h);
	if (res != TEE_SUCCESS)
		return res;
	if (n != sizeof(p) || noct_state_decode(p.ledger, sizeof(p.ledger), st) != NOCT_OK)
		return TEE_ERROR_CORRUPT_OBJECT;
	TEE_MemMove(server_pub, p.server_pub, NOCT_PUBKEY_SIZE);
	return TEE_SUCCESS;
}

/*
 * GP: creating a persistent object with initial data and OVERWRITE is atomic,
 * so a power cut leaves either the old or the new state, never a torn one.
 */
static TEE_Result store_state(const noct_ledger_state *st, const uint8_t server_pub[NOCT_PUBKEY_SIZE])
{
	struct persisted p;
	TEE_ObjectHandle h = TEE_HANDLE_NULL;
	TEE_Result res;
	uint32_t flags = TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_ACCESS_WRITE |
			 TEE_DATA_FLAG_ACCESS_WRITE_META | TEE_DATA_FLAG_OVERWRITE;

	noct_state_encode(st, p.ledger);
	TEE_MemMove(p.server_pub, server_pub, NOCT_PUBKEY_SIZE);
	res = TEE_CreatePersistentObject(NOCT_STORAGE, STATE_ID, sizeof(STATE_ID) - 1, flags,
					 TEE_HANDLE_NULL, &p, sizeof(p), &h);
	if (res == TEE_SUCCESS)
		TEE_CloseObject(h);
	return res;
}

static TEE_Result open_devkey(TEE_ObjectHandle *key)
{
	return TEE_OpenPersistentObject(NOCT_STORAGE, KEY_ID, sizeof(KEY_ID) - 1,
					TEE_DATA_FLAG_ACCESS_READ, key);
}

static TEE_Result create_devkey(void)
{
	TEE_ObjectHandle tk = TEE_HANDLE_NULL, pk = TEE_HANDLE_NULL;
	TEE_Attribute curve;
	TEE_Result res;

	res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_KEYPAIR, 256, &tk);
	if (res != TEE_SUCCESS)
		return res;
	TEE_InitValueAttribute(&curve, TEE_ATTR_ECC_CURVE, TEE_ECC_CURVE_NIST_P256, 0);
	res = TEE_GenerateKey(tk, 256, &curve, 1);
	if (res == TEE_SUCCESS)
		res = TEE_CreatePersistentObject(NOCT_STORAGE, KEY_ID, sizeof(KEY_ID) - 1,
						 TEE_DATA_FLAG_ACCESS_READ, tk, NULL, 0, &pk);
	if (pk != TEE_HANDLE_NULL)
		TEE_CloseObject(pk);
	TEE_FreeTransientObject(tk);
	return res;
}

/* Copy a big-endian coordinate right-aligned into 32 bytes. */
static TEE_Result get_coord(TEE_ObjectHandle key, uint32_t attr, uint8_t out[32])
{
	uint8_t buf[66];
	size_t len = sizeof(buf);
	TEE_Result res = TEE_GetObjectBufferAttribute(key, attr, buf, &len);

	if (res != TEE_SUCCESS)
		return res;
	if (len > 32)
		return TEE_ERROR_BAD_FORMAT;
	TEE_MemFill(out, 0, 32);
	TEE_MemMove(out + (32 - len), buf, len);
	return TEE_SUCCESS;
}

static TEE_Result devkey_public(uint8_t out[NOCT_PUBKEY_SIZE])
{
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_Result res = open_devkey(&key);

	if (res != TEE_SUCCESS)
		return res;
	res = get_coord(key, TEE_ATTR_ECC_PUBLIC_VALUE_X, out);
	if (res == TEE_SUCCESS)
		res = get_coord(key, TEE_ATTR_ECC_PUBLIC_VALUE_Y, out + 32);
	TEE_CloseObject(key);
	return res;
}

/* ------------------------------------------------------------- crypto */

static TEE_Result sha256(const void *msg, size_t len, uint8_t out[32])
{
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	size_t olen = 32;
	TEE_Result res = TEE_AllocateOperation(&op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);

	if (res != TEE_SUCCESS)
		return res;
	res = TEE_DigestDoFinal(op, msg, len, out, &olen);
	TEE_FreeOperation(op);
	return res;
}

static TEE_Result ecdsa_verify(const uint8_t pub[NOCT_PUBKEY_SIZE], const void *msg, size_t len,
			       const uint8_t sig[NOCT_SIG_SIZE])
{
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_Attribute a[3];
	uint8_t dig[32];
	TEE_Result res;

	res = sha256(msg, len, dig);
	if (res != TEE_SUCCESS)
		return res;
	res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_PUBLIC_KEY, 256, &key);
	if (res != TEE_SUCCESS)
		return res;
	TEE_InitRefAttribute(&a[0], TEE_ATTR_ECC_PUBLIC_VALUE_X, pub, 32);
	TEE_InitRefAttribute(&a[1], TEE_ATTR_ECC_PUBLIC_VALUE_Y, pub + 32, 32);
	TEE_InitValueAttribute(&a[2], TEE_ATTR_ECC_CURVE, TEE_ECC_CURVE_NIST_P256, 0);
	res = TEE_PopulateTransientObject(key, a, 3);
	if (res == TEE_SUCCESS)
		res = TEE_AllocateOperation(&op, NOCT_ALG_ECDSA, TEE_MODE_VERIFY, 256);
	if (res == TEE_SUCCESS)
		res = TEE_SetOperationKey(op, key);
	if (res == TEE_SUCCESS)
		res = TEE_AsymmetricVerifyDigest(op, NULL, 0, dig, sizeof(dig), sig, NOCT_SIG_SIZE);
	if (op != TEE_HANDLE_NULL)
		TEE_FreeOperation(op);
	TEE_FreeTransientObject(key);
	return res;
}

static TEE_Result ecdsa_sign(const void *msg, size_t len, uint8_t sig[NOCT_SIG_SIZE])
{
	TEE_ObjectHandle key = TEE_HANDLE_NULL;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	uint8_t dig[32];
	size_t slen = NOCT_SIG_SIZE;
	TEE_Result res;

	res = sha256(msg, len, dig);
	if (res == TEE_SUCCESS)
		res = open_devkey(&key);
	if (res != TEE_SUCCESS)
		return res;
	res = TEE_AllocateOperation(&op, NOCT_ALG_ECDSA, TEE_MODE_SIGN, 256);
	if (res == TEE_SUCCESS)
		res = TEE_SetOperationKey(op, key);
	if (res == TEE_SUCCESS)
		res = TEE_AsymmetricSignDigest(op, NULL, 0, dig, sizeof(dig), sig, &slen);
	if (res == TEE_SUCCESS && slen != NOCT_SIG_SIZE)
		res = TEE_ERROR_GENERIC;
	if (op != TEE_HANDLE_NULL)
		TEE_FreeOperation(op);
	TEE_CloseObject(key);
	return res;
}

/* ----------------------------------------------------------- commands */

static TEE_Result cmd_provision(uint32_t pt, TEE_Param p[4])
{
	const uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_VALUE_INPUT,
					     TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT);
	noct_ledger_state st;
	uint8_t existing[NOCT_PUBKEY_SIZE], server_pub[NOCT_PUBKEY_SIZE], b[8];
	uint64_t budget = 0;
	size_t i;
	TEE_Result res;

	if (pt != exp || p[0].memref.size != NOCT_PUBKEY_SIZE || p[2].memref.size != 8 ||
	    p[3].memref.size < NOCT_PUBKEY_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;
	/* Provisioning is one-shot: refuse if a state already exists. */
	if (load_state(&st, existing) == TEE_SUCCESS)
		return TEE_ERROR_ACCESS_DENIED;
	/* Copy out of shared memory before use (no double fetch). */
	TEE_MemMove(server_pub, p[0].memref.buffer, sizeof(server_pub));
	TEE_MemMove(b, p[2].memref.buffer, sizeof(b));
	for (i = 0; i < 8; i++)
		budget |= (uint64_t)b[i] << (8 * i);
	if (noct_ledger_init(&st, p[1].value.a, budget) != NOCT_OK)
		return TEE_ERROR_BAD_PARAMETERS;
	res = create_devkey();
	if (res == TEE_SUCCESS)
		res = store_state(&st, server_pub);
	if (res == TEE_SUCCESS)
		res = devkey_public(p[3].memref.buffer);
	if (res == TEE_SUCCESS)
		p[3].memref.size = NOCT_PUBKEY_SIZE;
	return res;
}

static TEE_Result cmd_get_pubkey(uint32_t pt, TEE_Param p[4])
{
	const uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE,
					     TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);
	TEE_Result res;

	if (pt != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	if (p[0].memref.size < NOCT_PUBKEY_SIZE) {
		p[0].memref.size = NOCT_PUBKEY_SIZE;
		return TEE_ERROR_SHORT_BUFFER;
	}
	res = devkey_public(p[0].memref.buffer);
	if (res == TEE_SUCCESS)
		p[0].memref.size = NOCT_PUBKEY_SIZE;
	return res;
}

static TEE_Result cmd_charge(uint32_t pt, TEE_Param p[4])
{
	const uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_INPUT,
					     TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT);
	noct_ledger_state st;
	noct_round_cfg cfg;
	uint8_t server_pub[NOCT_PUBKEY_SIZE];
	uint8_t cfg_copy[NOCT_CFG_SIZE], sig_copy[NOCT_SIG_SIZE], hash_copy[NOCT_HASH_SIZE];
	uint8_t out[NOCT_RCPT_SIZE + NOCT_SIG_SIZE];
	TEE_Result res;

	if (pt != exp || p[0].memref.size != NOCT_CFG_SIZE || p[1].memref.size != NOCT_SIG_SIZE ||
	    p[2].memref.size != NOCT_HASH_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;
	if (p[3].memref.size < sizeof(out)) {
		p[3].memref.size = sizeof(out);
		return TEE_ERROR_SHORT_BUFFER;
	}
	/* Copy inputs out of shared memory first: the normal world can modify it
	 * concurrently (TOCTOU / double-fetch). */
	TEE_MemMove(cfg_copy, p[0].memref.buffer, sizeof(cfg_copy));
	TEE_MemMove(sig_copy, p[1].memref.buffer, sizeof(sig_copy));
	TEE_MemMove(hash_copy, p[2].memref.buffer, sizeof(hash_copy));

	res = load_state(&st, server_pub);
	if (res != TEE_SUCCESS)
		return res;
	if (ecdsa_verify(server_pub, cfg_copy, sizeof(cfg_copy), sig_copy) != TEE_SUCCESS)
		return TEE_ERROR_SECURITY;
	if (noct_cfg_parse(cfg_copy, sizeof(cfg_copy), &cfg) != NOCT_OK)
		return TEE_ERROR_BAD_FORMAT;
	switch (noct_ledger_commit(&st, &cfg)) {
	case NOCT_OK:
		break;
	case NOCT_ERR_BUDGET:
		return NOCT_RES_BUDGET_EXHAUSTED; /* budget exhausted: device must stop contributing */
	case NOCT_ERR_REPLAY:
		return TEE_ERROR_ACCESS_DENIED;
	default:
		return TEE_ERROR_BAD_FORMAT;
	}
	/* Persist BEFORE releasing the receipt: a crash after this point can only
	 * lose a receipt (privacy-safe), never double-spend the budget. */
	res = store_state(&st, server_pub);
	if (res != TEE_SUCCESS)
		return res;
	noct_receipt_encode(&st, &cfg, hash_copy, out);
	res = ecdsa_sign(out, NOCT_RCPT_SIZE, out + NOCT_RCPT_SIZE);
	if (res != TEE_SUCCESS)
		return res;
	TEE_MemMove(p[3].memref.buffer, out, sizeof(out));
	p[3].memref.size = sizeof(out);
	return TEE_SUCCESS;
}

static TEE_Result cmd_status(uint32_t pt, TEE_Param p[4])
{
	const uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE,
					     TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);
	noct_ledger_state st;
	uint8_t server_pub[NOCT_PUBKEY_SIZE];
	TEE_Result res;

	if (pt != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	if (p[0].memref.size < NOCT_STATE_SIZE) {
		p[0].memref.size = NOCT_STATE_SIZE;
		return TEE_ERROR_SHORT_BUFFER;
	}
	res = load_state(&st, server_pub);
	if (res != TEE_SUCCESS)
		return res;
	noct_state_encode(&st, p[0].memref.buffer);
	p[0].memref.size = NOCT_STATE_SIZE;
	return TEE_SUCCESS;
}

/* -------------------------------------------------------- entry points */

TEE_Result TA_CreateEntryPoint(void)
{
	return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t pt, TEE_Param params[4], void **sess)
{
	(void)pt;
	(void)params;
	*sess = NULL;
	return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *sess)
{
	(void)sess;
}

TEE_Result TA_InvokeCommandEntryPoint(void *sess, uint32_t cmd, uint32_t pt, TEE_Param params[4])
{
	(void)sess;
	switch (cmd) {
	case NOCT_CMD_PROVISION:
		return cmd_provision(pt, params);
	case NOCT_CMD_GET_PUBKEY:
		return cmd_get_pubkey(pt, params);
	case NOCT_CMD_CHARGE:
		return cmd_charge(pt, params);
	case NOCT_CMD_STATUS:
		return cmd_status(pt, params);
	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}
}
