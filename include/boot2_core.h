// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef HW_RVL
#include <gctypes.h>
#else
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#endif

#define BOOT2_PAGE_SIZE 0x800u
#define BOOT2_SPARE_SIZE 0x40u
#define BOOT2_PHYSICAL_PAGE_SIZE (BOOT2_PAGE_SIZE + BOOT2_SPARE_SIZE)
#define BOOT2_PAGES_PER_BLOCK 64u
#define BOOT2_BLOCK_SIZE (BOOT2_PAGE_SIZE * BOOT2_PAGES_PER_BLOCK)
#define BOOT2_PHYSICAL_BLOCK_SIZE (BOOT2_PHYSICAL_PAGE_SIZE * BOOT2_PAGES_PER_BLOCK)
#define BOOT2_BLOCK_COUNT 8u
#define BOOT2_DATA_BOOT_SIZE (BOOT2_BLOCK_SIZE * BOOT2_BLOCK_COUNT)
#define BOOT2_PHYSICAL_BOOT_SIZE (BOOT2_PHYSICAL_BLOCK_SIZE * BOOT2_BLOCK_COUNT)

#define BOOT2_MAP_RECORD_SIZE 0x4cu
#define BOOT2_MAP_STATE_SIZE 0x40u
#define BOOT2_MAP_OFFSET_IN_BLOCK (BOOT2_BLOCK_SIZE - BOOT2_PAGE_SIZE)
#define BOOT2_MAX_MAPS (BOOT2_BLOCK_COUNT - 1u)
#define BOOT2_MAX_COPIES BOOT2_MAX_MAPS
#define BOOT2_CHAIN_CAPACITY BOOT2_MAX_MAPS
#define BOOT2_ECC_SIZE 16u

enum Boot2Direction {
    BOOT2_DIRECTION_FORWARD,
    BOOT2_DIRECTION_BACKWARD,
};

struct Boot2Map {
    u8 block;
    u8 record;
    u32 generation;
    u8 states[BOOT2_MAP_STATE_SIZE];
};

struct Boot2Copy {
    u8 first;
    u8 second;
    enum Boot2Direction direction;
    u32 map_generation;
    bool map_marked_unusable;
    bool primary;
    bool backup;
};

struct Boot2Layout {
    struct Boot2Map maps[BOOT2_MAX_MAPS];
    size_t map_count;

    bool has_newest_map;
    struct Boot2Map newest_map;
    u8 forward_chain[BOOT2_CHAIN_CAPACITY];
    size_t forward_chain_count;
    u8 backward_chain[BOOT2_CHAIN_CAPACITY];
    size_t backward_chain_count;

    struct Boot2Copy copies[BOOT2_MAX_COPIES];
    size_t copy_count;
};

bool Boot2RangeValid(size_t buffer_size, size_t offset, size_t length);
bool Boot2ReadU16BE(const u8 *data, size_t size, size_t offset, u16 *value);
bool Boot2ReadU32BE(const u8 *data, size_t size, size_t offset, u32 *value);
bool Boot2ReadU64BE(const u8 *data, size_t size, size_t offset, u64 *value);

bool Boot2ParseMap(const u8 *block, size_t block_size, u8 block_index,
                    struct Boot2Map *map);
bool Boot2DeletedPageUsable(const u8 *physical_page, size_t physical_page_size,
                            const u8 *data_block, size_t block_size,
                            u32 page_number);
bool Boot2ScanLayout(const u8 *blocks, size_t blocks_size,
                     struct Boot2Layout *layout);
bool Boot2ScanPhysicalLayout(const u8 *physical, size_t physical_size,
                             struct Boot2Layout *layout);
bool Boot2EncodeMapRecord(u32 generation, const u8 *states,
                          u8 *record);

bool Boot2CalculateEcc(const u8 *page, size_t page_size, u8 *ecc);
bool Boot2ProgrammedSpare(const u8 *page, size_t page_size, u8 *spare);

#define BOOT2_PAIR_SIZE (2u * BOOT2_BLOCK_SIZE)
#define BOOT2_MAX_PACKAGE_SIZE BOOT2_PAIR_SIZE
#define BOOT2_MAX_INSTALL_PACKAGE_SIZE (BOOT2_BLOCK_SIZE + BOOT2_MAP_OFFSET_IN_BLOCK)
#define BOOT2_MAP_OFFSET_IN_PAIR BOOT2_MAX_INSTALL_PACKAGE_SIZE
#define BOOT2_REPLACEMENT_SIZE (2u * BOOT2_PHYSICAL_BLOCK_SIZE)
#define BOOT2_DONOR_FIRST_BLOCK 1u
#define BOOT2_DONOR_SECOND_BLOCK 2u
#define BOOT2_TARGET_FIRST_BLOCK 3u
#define BOOT2_TARGET_SECOND_BLOCK 4u
#define BOOT2_BACKUP_FIRST_BLOCK 7u
#define BOOT2_BACKUP_SECOND_BLOCK 6u
#define BOOT2_CERTIFICATE_SIZE 0xa00u
#define BOOT2_TICKET_SIZE 0x2a4u
#define BOOT2_TMD_SIZE 0x208u
#define BOOT2_RSA2048_HEADER_SIZE 0x140u

struct Boot2ArmbootParts {
    u32 loader_size;
    u32 elf_size;
    u32 argument;
    const u8 *inner_elf;
};

enum Boot2SignatureStatus {
    BOOT2_SIGNATURE_OFFICIAL,
    BOOT2_SIGNATURE_FAKESIGNED,
    BOOT2_SIGNATURE_BAD,
    BOOT2_SIGNATURE_NOT_CHECKED,
};

struct Boot2Package {
    const u8 *raw;
    size_t raw_size;
    const u8 *header;
    const u8 *certificates;
    const u8 *ticket;
    const u8 *tmd;
    const u8 *encrypted_slot;
    u8 *plaintext;
    size_t plaintext_size;
    size_t cipher_size;
    size_t slot_size;
    u32 content_offset;
    u16 content_index;
    u16 title_version;
    u64 system_version;
    enum Boot2SignatureStatus ticket_signature;
    enum Boot2SignatureStatus tmd_signature;
    bool content_hash_matches;
    u8 title_key[16];
};

struct Boot2PackageReport {
    size_t package_size;
    size_t plaintext_size;
    u32 loader_size;
    u32 inner_elf_size;
    u16 title_version;
    u16 fakesign_scratch;
    u64 system_version;
    u8 content_sha1[20];
};

enum Boot2BuildStage {
    BOOT2_BUILD_STAGE_NONE,
    BOOT2_BUILD_STAGE_INPUT,
    BOOT2_BUILD_STAGE_DONOR_VALIDATION,
    BOOT2_BUILD_STAGE_STUB_COMPOSITION,
    BOOT2_BUILD_STAGE_SIZE_CALCULATION,
    BOOT2_BUILD_STAGE_CONTENT_HASH,
    BOOT2_BUILD_STAGE_FAKESIGN,
    BOOT2_BUILD_STAGE_AES_ENCRYPTION,
    BOOT2_BUILD_STAGE_CANDIDATE_PARSE,
    BOOT2_BUILD_STAGE_CANDIDATE_VERIFICATION,
    BOOT2_BUILD_STAGE_DONOR_PRESERVATION,
};

struct Boot2BuildError {
    enum Boot2BuildStage stage;
    int crypto_init_result;
    int crypto_operation_result;
    int crypto_close_result;
};

const char *Boot2BuildStageName(enum Boot2BuildStage stage);
bool Boot2ValidateInnerElf(const u8 *elf, size_t elf_size);
bool Boot2ParseArmboot(const u8 *content, size_t content_size,
                       struct Boot2ArmbootParts *parts);
bool Boot2ComposeFreshStub(const u8 *stub, size_t stub_size,
                           const u8 *inner_elf, size_t inner_elf_size,
                           u8 *output, size_t output_capacity, size_t *output_size);

bool Boot2ParsePackage(const u8 *data, size_t data_size, bool exact,
                       u8 *plaintext, size_t plaintext_capacity,
                       struct Boot2Package *package);
bool Boot2ValidateStockDonor(const struct Boot2Package *package);
bool Boot2VerifyModifiedPackage(const struct Boot2Package *package,
                                struct Boot2PackageReport *report);
bool Boot2BuildPackage(const struct Boot2Package *donor,
                       const u8 *stub, size_t stub_size,
                       u8 *output, size_t output_capacity, size_t *output_size,
                       u8 *plaintext, size_t plaintext_capacity,
                       struct Boot2Package *candidate,
                       struct Boot2PackageReport *report,
                       struct Boot2BuildError *error);

struct Boot2InstallPlan {
    const u8 *source_physical;
    const u8 *replacement;
    u32 old_generation;
    u32 new_generation;
    struct Boot2Map expected_map;
};

const char *Boot2ValidateFixedLayout(const u8 *physical, size_t physical_size,
                                     const struct Boot2Layout *layout,
                                     u32 *new_generation);
bool Boot2BuildReplacement(const u8 *package, size_t package_size,
                           const struct Boot2Map *newest, u32 new_generation,
                           u8 *replacement, size_t replacement_capacity,
                           struct Boot2Map *expected_map);
const char *Boot2PlanInstallation(const u8 *physical, size_t physical_size,
                                  const struct Boot2Layout *layout,
                                  const u8 *candidate, size_t candidate_size,
                                  u8 *replacement, size_t replacement_capacity,
                                  u8 *simulated, size_t simulated_capacity,
                                  struct Boot2InstallPlan *plan);
bool Boot2VerifyPlannedLayout(const struct Boot2InstallPlan *plan,
                              const u8 *simulated, size_t simulated_size);
