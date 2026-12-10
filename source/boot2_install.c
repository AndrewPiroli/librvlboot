// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "boot2_install.h"

#include <string.h>

const char *Boot2InstallStageName(enum Boot2InstallStage stage) {
    switch (stage) {
        case BOOT2_INSTALL_STAGE_NONE: return "none";
        case BOOT2_INSTALL_STAGE_INPUT: return "input validation";
        case BOOT2_INSTALL_STAGE_ERASE: return "target erase";
        case BOOT2_INSTALL_STAGE_ERASE_VERIFY: return "erase verification";
        case BOOT2_INSTALL_STAGE_PROGRAM: return "non-map page program";
        case BOOT2_INSTALL_STAGE_PROGRAM_VERIFY: return "non-map page verification";
        case BOOT2_INSTALL_STAGE_COMMIT_VERIFY: return "map commit verification";
        default: return "unknown";
    }
}

static bool Boot2InstallFail(struct Boot2InstallError *error,
                             enum Boot2InstallStage stage, u32 page,
                             int native_result,
                             enum Boot2NandReadStatus read_status) {
    error->stage = stage;
    error->page = page;
    error->native_result = native_result;
    error->read_status = read_status;
    return false;
}

static bool Boot2PageErased(const u8 *page) {
    for (size_t index = 0; index < BOOT2_PHYSICAL_PAGE_SIZE; index++) {
        if (page[index] != 0xff)
            return false;
    }
    return true;
}

static const u8 *Boot2ExpectedPage(const u8 *replacement, u32 page) {
    size_t replacement_page = page -
        BOOT2_TARGET_FIRST_BLOCK * BOOT2_PAGES_PER_BLOCK;
    return replacement + replacement_page * BOOT2_PHYSICAL_PAGE_SIZE;
}

static bool Boot2VerifyErasedPage(const struct Boot2InstallIo *io,
                                  u8 *scratch, u32 page,
                                  struct Boot2InstallError *error) {
    struct Boot2NandReadResult result;
    io->read_page(io->context, page, scratch, &result);
    if ((result.status != BOOT2_NAND_READ_OK &&
         result.status != BOOT2_NAND_READ_DELETED) ||
        !Boot2PageErased(scratch))
        return Boot2InstallFail(error, BOOT2_INSTALL_STAGE_ERASE_VERIFY,
                                page, result.native_result, result.status);
    return true;
}

static bool Boot2VerifyProgrammedPage(const u8 *replacement,
                                      const struct Boot2InstallIo *io,
                                      u8 *scratch, u32 page,
                                      enum Boot2InstallStage stage,
                                      struct Boot2InstallError *error) {
    struct Boot2NandReadResult result;
    io->read_page(io->context, page, scratch, &result);
    if (result.status != BOOT2_NAND_READ_OK ||
        memcmp(scratch, Boot2ExpectedPage(replacement, page),
               BOOT2_PHYSICAL_PAGE_SIZE))
        return Boot2InstallFail(error, stage, page, result.native_result,
                                result.status);
    return true;
}

bool Boot2InstallReplacement(const u8 *replacement,
                             const struct Boot2InstallIo *io, u8 *scratch,
                             struct Boot2InstallError *error) {
    if (!error)
        return false;
    memset(error, 0, sizeof(*error));
    if (!replacement || !io || !io->read_page || !io->erase_block ||
        !io->program_page || !io->commit_page || !scratch)
        return Boot2InstallFail(error, BOOT2_INSTALL_STAGE_INPUT, 0, 0,
                                BOOT2_NAND_READ_OK);

    for (u8 block = BOOT2_TARGET_FIRST_BLOCK;
         block <= BOOT2_TARGET_SECOND_BLOCK; block++) {
        int result = io->erase_block(io->write_consent, block);
        u32 first_page = block * BOOT2_PAGES_PER_BLOCK;
        if (result != 0)
            return Boot2InstallFail(error, BOOT2_INSTALL_STAGE_ERASE,
                                    first_page, result, BOOT2_NAND_READ_OK);
        for (u32 page = first_page; page < first_page + BOOT2_PAGES_PER_BLOCK;
             page++) {
            if (!Boot2VerifyErasedPage(io, scratch, page, error))
                return false;
        }
    }

    u32 first_page = BOOT2_TARGET_FIRST_BLOCK * BOOT2_PAGES_PER_BLOCK;
    u32 commit_page = BOOT2_TARGET_SECOND_BLOCK * BOOT2_PAGES_PER_BLOCK +
                      BOOT2_PAGES_PER_BLOCK - 1;
    for (u32 page = first_page; page < commit_page; page++) {
        int result = io->program_page(io->write_consent, page,
                                      Boot2ExpectedPage(replacement, page));
        if (result != 0)
            return Boot2InstallFail(error, BOOT2_INSTALL_STAGE_PROGRAM,
                                    page, result, BOOT2_NAND_READ_OK);
        if (!Boot2VerifyProgrammedPage(replacement, io, scratch, page,
                                       BOOT2_INSTALL_STAGE_PROGRAM_VERIFY,
                                       error))
            return false;
    }

    error->commit_result = io->commit_page(
        io->write_consent, commit_page, Boot2ExpectedPage(replacement, commit_page));
    if (!Boot2VerifyProgrammedPage(replacement, io, scratch, commit_page,
                                   BOOT2_INSTALL_STAGE_COMMIT_VERIFY, error))
        return false;

    error->page = commit_page;
    return true;
}
