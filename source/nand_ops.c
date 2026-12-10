// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include <stdbool.h>
#include <stdio.h>
#include <malloc.h>
#include <string.h>

#include <gccore.h>
#include <ogc/lwp_watchdog.h>

#include "nand_ops.h"

#define CONSENTKEY 0x55

static const u8 NandWriteConsentText[] =  {0x39, 0x3C, 0x37, 0x27, 0x23, 0x39, 0x37, 0x3A, 0x3A, 0x21, 0x78, 0x34, 0x39, 0x25, 0x3D, 0x34, 0x75, 0x1C, 0x75, 0x20, 0x3B, 0x31, 0x30, 0x27, 0x26, 0x21, 0x34, 0x3B, 0x31, 0x75, 0x21, 0x3D, 0x34, 0x21, 0x75, 0x22, 0x27, 0x3C, 0x21, 0x3C, 0x3B, 0x32, 0x75, 0x37, 0x3A, 0x3A, 0x21, 0x67, 0x75, 0x36, 0x34, 0x3B, 0x75, 0x25, 0x30, 0x27, 0x38, 0x34, 0x3B, 0x30, 0x3B, 0x21, 0x39, 0x2C, 0x75, 0x37, 0x27, 0x3C, 0x36, 0x3E, 0x75, 0x21, 0x3D, 0x3C, 0x26, 0x75, 0x02, 0x3C, 0x3C, 0x75, 0x34, 0x3B, 0x31, 0x75, 0x1C, 0x75, 0x25, 0x27, 0x3A, 0x38, 0x3C, 0x26, 0x30, 0x75, 0x1C, 0x75, 0x3D, 0x34, 0x23, 0x30, 0x75, 0x21, 0x30, 0x26, 0x21, 0x30, 0x31, 0x75, 0x21, 0x3D, 0x3C, 0x26, 0x75, 0x36, 0x3A, 0x31, 0x30, 0x75, 0x22, 0x30, 0x39, 0x39};
static u64 m_write_consent;
static s32 m_flashfd = -1;

void FreeEccStats(struct EccFailureStatistics *stats) {
    while (stats) {
        struct EccFailureStatistics *next = stats->next;
        free(stats);
        stats = next;
    }
}

bool OpenDevFlash(void) {
    s32 fd = IOS_Open("/dev/flash", 0);
    if (fd == -5)
        printf("-5 (Too many connections)\n");
    return (m_flashfd = fd) >= 0;
}

void CloseDevFlash(void) {
    if (m_flashfd >= 0) {
        IOS_Close(m_flashfd);
        m_flashfd = -1;
    }
}

static inline bool xorcmp(const char* acknowledgement) {
    if (!acknowledgement || strlen(acknowledgement) < sizeof NandWriteConsentText)
        return false;
    for (size_t i = 0; i < sizeof NandWriteConsentText;i++) {
        if (((u8)acknowledgement[i] ^ CONSENTKEY) != NandWriteConsentText[i])
            return false;
    }
    return true;
#undef CONSENTKEY
}

u64 NandWriteConsent(const char *acknowledgement) {
    if (!xorcmp(acknowledgement))
        return 0;
    u64 token = gettime();
    if (!token)
        token = 1;
    m_write_consent = token;
    return token;
}

static bool NandWriteConsentValid(u64 token) {
    return token && token == m_write_consent;
}

struct ReadPageResult ReadPagesTo(u8* buf, u32 buf_len, u32 pageno, u32 num_pages) {
    struct EccFailureStatistics* EccFail = NULL;
    struct ReadPageResult res;
    res.OkPages = 0;
    res.LastError = 0;
    res.FailedOp = NANDOPS_NEEDINIT;
    res.EccPages = NULL;

    if (m_flashfd < 0) {
        res.LastError = -1;
        goto out;
    }
    if (buf == NULL) {
        res.LastError = -1;
        res.FailedOp = NANDOPS_NULLPTR;
        goto out;
    }
    if (((intptr_t)buf & 31) != 0) {
        res.LastError = -1;
        res.FailedOp = NANDOPS_CKALIGN;
        goto out;
    }
    if (buf_len < num_pages * PAGE_LEN) {
        res.LastError = -1;
        res.FailedOp = NANDOPS_BUFLEN;
        goto out;
    }
    for (int CurPage = pageno;CurPage < (pageno + num_pages);CurPage++) {
        s32 seek_res = IOS_Seek(m_flashfd, CurPage, 0);
        if (seek_res != CurPage) {
            res.LastError = seek_res;
            res.FailedOp = NANDOPS_SEEK;
            goto out;
        }
        s32 read_res = IOS_Read(m_flashfd, buf + (CurPage - pageno) * PAGE_LEN, PAGE_LEN);
        if (read_res == -11 || read_res == -12) {
            // ECC Error. 11 = Correctable (and corrected), 12 = Uncorrectable
            // IOS still gets us the page in the event of an ECC error
            // Deleted Pages will still be attempted to be corrected by IOS, but return uncorrectable. We detect this via ecc being all 0xff
            // In some cases where the page is not zeroed, this can lead to IOS starting to correct the page, creating a mismatch between an IOS dump and a mini dump.
            // For our purposes of installing BootMii, this does not matter.
            bool actuallydeleted = true;
            u8* ecc = (buf + (CurPage - pageno) * PAGE_LEN)+DATA_LEN;
            for (u8* p=ecc;p<ecc+EXT_LEN;p+=4) {
                if (*((u32*)p) != 0xFFFFFFFF){
                    actuallydeleted = false;
                }
            }
            struct EccFailureStatistics *failure = malloc(sizeof(*failure));
            if (!failure) {
                res.LastError = -1;
                res.FailedOp = NANDOPS_ALLOC;
                goto out;
            }
            failure->page = CurPage;
            failure->next = NULL;
            if (read_res == -11)
                failure->status = 0;
            else if (read_res == -12 && !actuallydeleted)
                failure->status = 1;
            else
                failure->status = 2;

            if (res.EccPages)
                EccFail->next = failure;
            else
                res.EccPages = failure;
            EccFail = failure;
        }
        else if (read_res != PAGE_LEN) { // Any other error is fatal as the copy isn't done.
            res.LastError = read_res;
            res.FailedOp = NANDOPS_READ;
            goto out;
        }
        res.OkPages++;
    }
out:
    return res;
}

void NandReadPageForInstall(void *context, u32 page, u8 *output,
                            struct Boot2NandReadResult *result) {
    (void)context;
    result->status = BOOT2_NAND_READ_IO_ERROR;
    result->native_result = 0;
    if (page >= NUM_BOOT_PAGES) {
        result->native_result = -4;
        return;
    }

    struct ReadPageResult read_result = ReadPagesTo(
        output, BOOT2_PHYSICAL_PAGE_SIZE, page, 1);
    if (read_result.OkPages != 1) {
        result->native_result = read_result.LastError;
        FreeEccStats(read_result.EccPages);
        return;
    }
    if (!read_result.EccPages) {
        result->status = BOOT2_NAND_READ_OK;
        result->native_result = PAGE_LEN;
    }
    else {
        result->native_result = read_result.EccPages->status == 0 ? -11 : -12;
        if (read_result.EccPages->status == 0)
            result->status = BOOT2_NAND_READ_CORRECTED;
        else if (read_result.EccPages->status == 1)
            result->status = BOOT2_NAND_READ_UNCORRECTABLE;
        else
            result->status = BOOT2_NAND_READ_DELETED;
    }
    FreeEccStats(read_result.EccPages);
}

s32 NandEraseBlockForInstall(u64 consent, u8 block) {
    if (!NandWriteConsentValid(consent) ||
        (block != BOOT2_TARGET_FIRST_BLOCK &&
         block != BOOT2_TARGET_SECOND_BLOCK) || m_flashfd < 0)
        return -4;
    u32 first_page = block * BOOT2_PAGES_PER_BLOCK;
    s32 result = IOS_Seek(m_flashfd, first_page, 0);
    if (result != (s32)first_page)
        return result;
    return IOS_Ioctl(m_flashfd, 3, NULL, 0, NULL, 0);
}

static s32 NandWritePageForInstall(u64 consent, u32 page,
                                   const u8 *physical_page) {
    if (!NandWriteConsentValid(consent) || !physical_page ||
        ((intptr_t)physical_page & 31) || m_flashfd < 0)
        return -4;
    s32 result = IOS_Seek(m_flashfd, page, 0);
    if (result != (s32)page)
        return result;
    result = IOS_Write(m_flashfd, physical_page, BOOT2_PHYSICAL_PAGE_SIZE);
    return result == BOOT2_PHYSICAL_PAGE_SIZE ? 0 : result;
}

s32 NandProgramPageForInstall(u64 consent, u32 page, const u8 *physical_page) {
    u32 first_page = BOOT2_TARGET_FIRST_BLOCK * BOOT2_PAGES_PER_BLOCK;
    u32 commit_page = BOOT2_TARGET_SECOND_BLOCK * BOOT2_PAGES_PER_BLOCK +
                      BOOT2_PAGES_PER_BLOCK - 1;
    if (page < first_page || page >= commit_page)
        return -4;
    return NandWritePageForInstall(consent, page, physical_page);
}

s32 NandCommitPageForInstall(u64 consent, u32 page, const u8 *physical_page) {
    u32 commit_page = BOOT2_TARGET_SECOND_BLOCK * BOOT2_PAGES_PER_BLOCK +
                      BOOT2_PAGES_PER_BLOCK - 1;
    if (page != commit_page)
        return -4;
    return NandWritePageForInstall(consent, page, physical_page);
}

