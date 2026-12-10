// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

#include "boot2_core.h"

enum Boot2NandReadStatus {
    BOOT2_NAND_READ_OK,
    BOOT2_NAND_READ_CORRECTED,
    BOOT2_NAND_READ_DELETED,
    BOOT2_NAND_READ_UNCORRECTABLE,
    BOOT2_NAND_READ_IO_ERROR,
};

struct Boot2NandReadResult {
    enum Boot2NandReadStatus status;
    int native_result;
};

struct Boot2InstallIo {
    void *context;
    u64 write_consent;
    void (*read_page)(void *context, u32 page, u8 *output,
                      struct Boot2NandReadResult *result);
    int (*erase_block)(u64 consent, u8 block);
    int (*program_page)(u64 consent, u32 page, const u8 *physical_page);
    int (*commit_page)(u64 consent, u32 page, const u8 *physical_page);
};

enum Boot2InstallStage {
    BOOT2_INSTALL_STAGE_NONE,
    BOOT2_INSTALL_STAGE_INPUT,
    BOOT2_INSTALL_STAGE_ERASE,
    BOOT2_INSTALL_STAGE_ERASE_VERIFY,
    BOOT2_INSTALL_STAGE_PROGRAM,
    BOOT2_INSTALL_STAGE_PROGRAM_VERIFY,
    BOOT2_INSTALL_STAGE_COMMIT_VERIFY,
};

struct Boot2InstallError {
    enum Boot2InstallStage stage;
    u32 page;
    int native_result;
    int commit_result;
    enum Boot2NandReadStatus read_status;
};

const char *Boot2InstallStageName(enum Boot2InstallStage stage);
bool Boot2InstallReplacement(const u8 *replacement,
                             const struct Boot2InstallIo *io, u8 *scratch,
                             struct Boot2InstallError *error);
