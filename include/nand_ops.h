// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

#include <stdbool.h>
#include <gctypes.h>

#include "boot2_install.h"

#define DATA_LEN 2048
#define EXT_LEN 64
#define PAGE_LEN (DATA_LEN + EXT_LEN)
#define NUM_BOOT_PAGES 0x200

struct ReadPageResult {
    u32 OkPages;
    s32 LastError;
    s32 FailedOp;
    struct EccFailureStatistics* EccPages;
};

enum NandOp {
    NANDOPS_NEEDINIT,
    NANDOPS_ALLOC,
    NANDOPS_CKALIGN,
    NANDOPS_NULLPTR,
    NANDOPS_BUFLEN,
    NANDOPS_SEEK,
    NANDOPS_READ
};

struct EccFailureStatistics {
    u32 page;
    u8 status; // 0 = corrected, 1 == uncorrectable, 2 == deleted
    struct EccFailureStatistics *next;
};

void FreeEccStats(struct EccFailureStatistics *stats);
bool OpenDevFlash(void);
void CloseDevFlash(void);
struct ReadPageResult ReadPagesTo(u8*, u32, u32, u32);

u64 NandWriteConsent(const char *acknowledgement);
void NandReadPageForInstall(void *context, u32 page, u8 *output,
                            struct Boot2NandReadResult *result);
s32 NandEraseBlockForInstall(u64 consent, u8 block);
s32 NandProgramPageForInstall(u64 consent, u32 page, const u8 *physical_page);
s32 NandCommitPageForInstall(u64 consent, u32 page, const u8 *physical_page);
