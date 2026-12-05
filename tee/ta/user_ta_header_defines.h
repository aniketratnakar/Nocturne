/* SPDX-License-Identifier: LicenseRef-Proprietary */
/* Copyright (c) 2026 Aniket Ratnakar. All rights reserved. */
#ifndef USER_TA_HEADER_DEFINES_H
#define USER_TA_HEADER_DEFINES_H

#include <lunashard_ta.h>

#define TA_UUID LUNASHARD_TA_UUID

/* One instance shared by all sessions: the ledger is a single serialised authority. */
#define TA_FLAGS (TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION | TA_FLAG_INSTANCE_KEEP_ALIVE)

#define TA_STACK_SIZE (8 * 1024)
#define TA_DATA_SIZE (32 * 1024)

#define TA_VERSION "0.1"
#define TA_DESCRIPTION "Lunashard privacy ledger (Renyi filter, anti-replay, receipts)"

#endif
