/* SPDX-License-Identifier: LicenseRef-Proprietary */
/* Copyright (c) 2026 Aniket Ratnakar. All rights reserved. */
/* Minimal GlobalPlatform TEE Client API declarations (CI type-check only). */
#ifndef STUB_TEE_CLIENT_API_H
#define STUB_TEE_CLIENT_API_H
#include <stddef.h>
#include <stdint.h>

typedef uint32_t TEEC_Result;
typedef struct { uint32_t timeLow; uint16_t timeMid; uint16_t timeHiAndVersion; uint8_t clockSeqAndNode[8]; } TEEC_UUID;
typedef struct { int fd; } TEEC_Context;
typedef struct { TEEC_Context *ctx; uint32_t session_id; } TEEC_Session;
typedef struct { void *buffer; size_t size; } TEEC_TempMemoryReference;
typedef struct { uint32_t a, b; } TEEC_Value;
typedef union { TEEC_TempMemoryReference tmpref; TEEC_Value value; } TEEC_Parameter;
typedef struct { uint32_t started; uint32_t paramTypes; TEEC_Parameter params[4]; } TEEC_Operation;

#define TEEC_SUCCESS 0x00000000
#define TEEC_ERROR_OVERFLOW 0xFFFF300F
#define TEEC_NONE 0x0
#define TEEC_VALUE_INPUT 0x1
#define TEEC_MEMREF_TEMP_INPUT 0x5
#define TEEC_MEMREF_TEMP_OUTPUT 0x6
#define TEEC_LOGIN_PUBLIC 0x0
#define TEEC_PARAM_TYPES(p0, p1, p2, p3) ((p0) | ((p1) << 4) | ((p2) << 8) | ((p3) << 12))

TEEC_Result TEEC_InitializeContext(const char *name, TEEC_Context *context);
void TEEC_FinalizeContext(TEEC_Context *context);
TEEC_Result TEEC_OpenSession(TEEC_Context *context, TEEC_Session *session, const TEEC_UUID *destination,
			     uint32_t connectionMethod, const void *connectionData, TEEC_Operation *operation,
			     uint32_t *returnOrigin);
void TEEC_CloseSession(TEEC_Session *session);
TEEC_Result TEEC_InvokeCommand(TEEC_Session *session, uint32_t commandID, TEEC_Operation *operation,
			       uint32_t *returnOrigin);
#endif
