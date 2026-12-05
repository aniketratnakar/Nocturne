/* SPDX-License-Identifier: LicenseRef-Proprietary */
/* Copyright (c) 2026 Aniket Ratnakar. All rights reserved. */
/* Interface shared by the Lunashard ledger TA and its normal-world client. */
#ifndef LUNASHARD_TA_H
#define LUNASHARD_TA_H

/* 4d3af643-48b4-4f08-bf8e-6e213831330b */
#define LUNASHARD_TA_UUID                                                   \
	{ 0x4d3af643, 0x48b4, 0x4f08,                                      \
	  { 0xbf, 0x8e, 0x6e, 0x21, 0x38, 0x31, 0x33, 0x0b } }

/*
 * PROVISION (factory only, once)
 *   [in]  memref  server config public key, P-256 X||Y (64 bytes)
 *   [in]  value   a = filter order index, b = reserved (0)
 *   [in]  memref  budget in micro-RDP units, u64 little-endian (8 bytes)
 *   [out] memref  device public key X||Y (64 bytes)
 */
#define LUNA_CMD_PROVISION 0

/*
 * GET_PUBKEY
 *   [out] memref  device public key X||Y (64 bytes)
 */
#define LUNA_CMD_GET_PUBKEY 1

/*
 * CHARGE
 *   [in]  memref  RoundConfig (224 bytes)
 *   [in]  memref  ECDSA-P256 signature of the assimilator over it, r||s (64 bytes)
 *   [in]  memref  SHA-256 of the update payload (32 bytes)
 *   [out] memref  Receipt (104 bytes) || device signature r||s (64 bytes)
 */
#define LUNA_CMD_CHARGE 2

/*
 * STATUS
 *   [out] memref  serialized ledger state (LUNA_STATE_SIZE bytes)
 */
#define LUNA_CMD_STATUS 3

#define LUNA_PUBKEY_SIZE 64
#define LUNA_SIG_SIZE 64
#define LUNA_HASH_SIZE 32

#endif
