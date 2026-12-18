// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Cross platform boot2 core
#include "boot2_core.h"
#include "boot2_crypto.h"

#include <string.h>

static const u8 Boot2MapMagic[8] = {
    0x26, 0xf2, 0x9a, 0x40, 0x1e, 0xe6, 0x84, 0xcf,
};

bool Boot2RangeValid(size_t buffer_size, size_t offset, size_t length) {
    return offset <= buffer_size && length <= buffer_size - offset;
}

bool Boot2ReadU16BE(const u8 *data, size_t size, size_t offset, u16 *value) {
    if (!data || !value || !Boot2RangeValid(size, offset, 2))
        return false;
    *value = (u16)((u16)data[offset] << 8) |
             (u16)data[offset + 1];
    return true;
}

bool Boot2ReadU32BE(const u8 *data, size_t size, size_t offset, u32 *value) {
    if (!data || !value || !Boot2RangeValid(size, offset, 4))
        return false;
    *value = (u32)data[offset] << 24 |
             (u32)data[offset + 1] << 16 |
             (u32)data[offset + 2] << 8 |
             (u32)data[offset + 3];
    return true;
}

bool Boot2ReadU64BE(const u8 *data, size_t size, size_t offset, u64 *value) {
    if (!data || !value || !Boot2RangeValid(size, offset, 8))
        return false;
    *value = (u64)data[offset] << 56 |
             (u64)data[offset + 1] << 48 |
             (u64)data[offset + 2] << 40 |
             (u64)data[offset + 3] << 32 |
             (u64)data[offset + 4] << 24 |
             (u64)data[offset + 5] << 16 |
             (u64)data[offset + 6] << 8 |
             (u64)data[offset + 7];
    return true;
}

bool Boot2EncodeMapRecord(u32 generation, const u8 *states,
                          u8 *record) {
    if (!states || !record)
        return false;

    memcpy(record, Boot2MapMagic, sizeof(Boot2MapMagic));
    record[8] = (u8)(generation >> 24);
    record[9] = (u8)(generation >> 16);
    record[10] = (u8)(generation >> 8);
    record[11] = (u8)generation;
    memcpy(record + 12, states, BOOT2_MAP_STATE_SIZE);
    return true;
}

static bool Boot2ParseMapPage(const u8 *page, u8 block_index,
                              struct Boot2Map *map) {
    const u8 *records[3];
    const u8 *selected;
    struct Boot2Map parsed = { 0 };
    size_t selected_index;

    if (!page || !map || block_index < 1 || block_index >= BOOT2_BLOCK_COUNT)
        return false;
    for (size_t index = 0; index < 3; index++)
        records[index] = page + index * BOOT2_MAP_RECORD_SIZE;

    if (!memcmp(records[0], Boot2MapMagic, sizeof(Boot2MapMagic)) &&
        (!memcmp(records[0], records[1], BOOT2_MAP_RECORD_SIZE) ||
         !memcmp(records[0], records[2], BOOT2_MAP_RECORD_SIZE))) {
        selected_index = 0;
    }
    else if (!memcmp(records[1], Boot2MapMagic, sizeof(Boot2MapMagic)) &&
             !memcmp(records[1], records[2], BOOT2_MAP_RECORD_SIZE)) {
        selected_index = 1;
    }
    else {
        return false;
    }

    selected = records[selected_index];
    parsed.block = block_index;
    parsed.record = (u8)selected_index;
    if (!Boot2ReadU32BE(selected, BOOT2_MAP_RECORD_SIZE, 8, &parsed.generation))
        return false;
    memcpy(parsed.states, selected + 12, BOOT2_MAP_STATE_SIZE);
    *map = parsed;
    return true;
}

bool Boot2ParseMap(const u8 *block, size_t block_size, u8 block_index,
                   struct Boot2Map *map) {
    if (!block || block_size < BOOT2_BLOCK_SIZE)
        return false;
    return Boot2ParseMapPage(block + BOOT2_MAP_OFFSET_IN_BLOCK,
                             block_index, map);
}

bool Boot2DeletedPageUsable(const u8 *physical_page, size_t physical_page_size,
                            const u8 *data_block, size_t block_size,
                            u32 page_number) {
    if (!physical_page || physical_page_size < BOOT2_PHYSICAL_PAGE_SIZE ||
        page_number >= BOOT2_BLOCK_COUNT * BOOT2_PAGES_PER_BLOCK)
        return false;

    bool erased = true;
    for (size_t index = 0; index < BOOT2_PHYSICAL_PAGE_SIZE; index++) {
        if (physical_page[index] != 0xff) {
            erased = false;
            break;
        }
    }
    if (erased)
        return true;

    if (page_number % BOOT2_PAGES_PER_BLOCK != BOOT2_PAGES_PER_BLOCK - 1)
        return false;

    struct Boot2Map map;
    u8 block = (u8)(page_number / BOOT2_PAGES_PER_BLOCK);
    return Boot2ParseMap(data_block, block_size, block, &map);
}

static bool Boot2CandidateFromMap(const struct Boot2Map *map, u8 *first_out,
                                  enum Boot2Direction *direction_out) {
    int second = map->block;
    int first;
    int step;
    enum Boot2Direction direction;

    if (second <= 4) {
        first = 1;
        step = 1;
        direction = BOOT2_DIRECTION_FORWARD;
    }
    else {
        first = 7;
        step = -1;
        direction = BOOT2_DIRECTION_BACKWARD;
    }

    while (first != second && map->states[first] != 0)
        first += step;
    if (first == second)
        return false;

    int next = first + step;
    while (next != second && map->states[next] != 0)
        next += step;
    if (next != second)
        return false;

    *first_out = (u8)first;
    *direction_out = direction;
    return true;
}

static bool Boot2FinishLayout(struct Boot2Layout *layout) {
    for (size_t index = 0; index < layout->map_count; index++) {
        const struct Boot2Map *map = &layout->maps[index];
        if (!layout->has_newest_map || map->generation > layout->newest_map.generation) {
            layout->newest_map = *map;
            layout->has_newest_map = true;
        }
    }

    if (layout->has_newest_map) {
        for (u8 block = 1; block < BOOT2_BLOCK_COUNT; block++) {
            if (layout->newest_map.states[block] == 0)
                layout->forward_chain[layout->forward_chain_count++] = block;
        }
        for (u8 block = BOOT2_BLOCK_COUNT - 1; block >= 1; block--) {
            if (layout->newest_map.states[block] == 0)
                layout->backward_chain[layout->backward_chain_count++] = block;
        }
    }

    for (size_t index = 0; index < layout->map_count; index++) {
        const struct Boot2Map *map = &layout->maps[index];
        struct Boot2Copy copy = { 0 };
        copy.second = map->block;
        copy.map_generation = map->generation;
        if (!Boot2CandidateFromMap(map, &copy.first, &copy.direction))
            continue;

        if (layout->has_newest_map &&
            (layout->newest_map.states[copy.first] != 0 ||
             layout->newest_map.states[map->block] != 0)) {
            copy.map_marked_unusable = true;
        }
        layout->copies[layout->copy_count++] = copy;
    }

    for (size_t index = 0; index < layout->copy_count; index++) {
        if (!layout->copies[index].map_marked_unusable) {
            layout->copies[index].primary = true;
            break;
        }
    }
    for (size_t index = layout->copy_count; index > 0; index--) {
        struct Boot2Copy *copy = &layout->copies[index - 1];
        if (!copy->map_marked_unusable && copy->direction == BOOT2_DIRECTION_BACKWARD) {
            copy->backup = true;
            break;
        }
    }

    return true;
}

bool Boot2ScanLayout(const u8 *blocks, size_t blocks_size,
                     struct Boot2Layout *layout) {
    if (!layout)
        return false;
    memset(layout, 0, sizeof(*layout));
    if (!blocks || blocks_size < BOOT2_DATA_BOOT_SIZE)
        return false;

    for (u8 block = 1; block < BOOT2_BLOCK_COUNT; block++) {
        struct Boot2Map map;
        const u8 *data = blocks + (size_t)block * BOOT2_BLOCK_SIZE;
        if (Boot2ParseMap(data, BOOT2_BLOCK_SIZE, block, &map))
            layout->maps[layout->map_count++] = map;
    }
    return Boot2FinishLayout(layout);
}

bool Boot2ScanPhysicalLayout(const u8 *physical, size_t physical_size,
                             struct Boot2Layout *layout) {
    if (!layout)
        return false;
    memset(layout, 0, sizeof(*layout));
    if (!physical || physical_size != BOOT2_PHYSICAL_BOOT_SIZE)
        return false;

    for (u8 block = 1; block < BOOT2_BLOCK_COUNT; block++) {
        struct Boot2Map map;
        size_t page = (size_t)block * BOOT2_PAGES_PER_BLOCK +
                      BOOT2_PAGES_PER_BLOCK - 1;
        const u8 *map_page = physical + page * BOOT2_PHYSICAL_PAGE_SIZE;
        if (Boot2ParseMapPage(map_page, block, &map))
            layout->maps[layout->map_count++] = map;
    }
    return Boot2FinishLayout(layout);
}

static u8 Boot2Parity(u8 value) {
    u8 parity = 0;
    while (value) {
        parity ^= value & 1;
        value >>= 1;
    }
    return parity;
}

bool Boot2CalculateEcc(const u8 *page, size_t page_size, u8 *ecc) {
    u8 result[BOOT2_ECC_SIZE];

    if (!page || !ecc || page_size != BOOT2_PAGE_SIZE)
        return false;

    for (size_t unit = 0; unit < 4; unit++) {
        u8 a[12][2] = { { 0 } };
        for (size_t index = 0; index < 512; index++) {
            u8 value = page[unit * 512 + index];
            for (size_t bit = 0; bit < 9; bit++)
                a[bit + 3][(index >> bit) & 1] ^= value;
        }

        u8 value = a[3][0] ^ a[3][1];
        a[0][0] = value & 0x55;
        a[0][1] = value & 0xaa;
        a[1][0] = value & 0x33;
        a[1][1] = value & 0xcc;
        a[2][0] = value & 0x0f;
        a[2][1] = value & 0xf0;

        u16 a0 = 0;
        u16 a1 = 0;
        for (size_t pair = 0; pair < 12; pair++) {
            a0 |= (u16)Boot2Parity(a[pair][0]) << pair;
            a1 |= (u16)Boot2Parity(a[pair][1]) << pair;
        }

        size_t offset = unit * 4;
        result[offset] = (u8)a0;
        result[offset + 1] = (u8)(a0 >> 8);
        result[offset + 2] = (u8)a1;
        result[offset + 3] = (u8)(a1 >> 8);
    }

    memcpy(ecc, result, sizeof(result));
    return true;
}

bool Boot2ProgrammedSpare(const u8 *page, size_t page_size, u8 *spare) {
    u8 ecc[BOOT2_ECC_SIZE];

    if (!spare || !Boot2CalculateEcc(page, page_size, ecc))
        return false;

    memset(spare, 0, BOOT2_SPARE_SIZE);
    spare[0] = 0xff;
    memcpy(spare + 0x30, ecc, sizeof(ecc));
    return true;
}

static void Boot2WriteU32BE(u8 *data, size_t offset, u32 value) {
    data[offset] = (u8)(value >> 24);
    data[offset + 1] = (u8)(value >> 16);
    data[offset + 2] = (u8)(value >> 8);
    data[offset + 3] = (u8)value;
}

static void Boot2WriteU64BE(u8 *data, size_t offset, u64 value) {
    for (size_t index = 0; index < 8; index++)
        data[offset + index] = (u8)(value >> ((7 - index) * 8));
}

static bool Boot2AlignUp(size_t size, size_t alignment, size_t *aligned) {
    if (!alignment || (alignment & (alignment - 1)) ||
        size > SIZE_MAX - (alignment - 1))
        return false;
    *aligned = (size + alignment - 1) & ~(alignment - 1);
    return true;
}

bool Boot2ValidateInnerElf(const u8 *elf, size_t elf_size) {
    static const u8 prefix[9] = {
        0x7f, 0x45, 0x4c, 0x46, 0x01, 0x02, 0x01, 0x61, 0x01,
    };
    u16 type;
    u16 machine;
    u16 elf_header_size;
    u16 program_header_size;
    u16 program_header_count;
    u32 version;
    u32 program_offset;
    bool has_nonempty_load = false;

    if (!elf || elf_size < 52 || memcmp(elf, prefix, sizeof(prefix)) ||
        !Boot2ReadU16BE(elf, elf_size, 16, &type) || type != 2 ||
        !Boot2ReadU16BE(elf, elf_size, 18, &machine) || machine != 40 ||
        !Boot2ReadU32BE(elf, elf_size, 20, &version) || version != 1 ||
        !Boot2ReadU32BE(elf, elf_size, 28, &program_offset) || !program_offset ||
        !Boot2ReadU16BE(elf, elf_size, 40, &elf_header_size) || elf_header_size != 52 ||
        !Boot2ReadU16BE(elf, elf_size, 42, &program_header_size) ||
        program_header_size != 32 ||
        !Boot2ReadU16BE(elf, elf_size, 44, &program_header_count) ||
        !program_header_count)
        return false;

    size_t table_size = (size_t)program_header_size * program_header_count;
    if (!Boot2RangeValid(elf_size, program_offset, table_size))
        return false;

    for (size_t index = 0; index < program_header_count; index++) {
        size_t offset = program_offset + index * 32;
        u32 segment_type;
        if (!Boot2ReadU32BE(elf, elf_size, offset, &segment_type))
            return false;
        if (segment_type != 1)
            continue;

        u32 source_offset;
        u32 destination;
        u32 file_size;
        u32 memory_size;
        if (!Boot2ReadU32BE(elf, elf_size, offset + 4, &source_offset) ||
            !Boot2ReadU32BE(elf, elf_size, offset + 12, &destination) ||
            !Boot2ReadU32BE(elf, elf_size, offset + 16, &file_size) ||
            !Boot2ReadU32BE(elf, elf_size, offset + 20, &memory_size) ||
            !memory_size || file_size > memory_size ||
            file_size > UINT32_MAX - destination ||
            !Boot2RangeValid(elf_size, source_offset, file_size))
            return false;
        if (file_size)
            has_nonempty_load = true;
    }

    return has_nonempty_load;
}

bool Boot2ParseArmboot(const u8 *content, size_t content_size,
                       struct Boot2ArmbootParts *parts) {
    struct Boot2ArmbootParts parsed = { 0 };
    u32 header_size;
    if (!content || !parts || content_size < 16 ||
        !Boot2ReadU32BE(content, content_size, 0, &header_size) ||
        !Boot2ReadU32BE(content, content_size, 4, &parsed.loader_size) ||
        !Boot2ReadU32BE(content, content_size, 8, &parsed.elf_size) ||
        !Boot2ReadU32BE(content, content_size, 12, &parsed.argument) ||
        header_size < 16)
        return false;

    size_t loader_offset = header_size;
    size_t loader_size = parsed.loader_size;
    size_t elf_size = parsed.elf_size;
    if (loader_offset > SIZE_MAX - loader_size)
        return false;
    size_t elf_offset = loader_offset + loader_size;
    if (elf_offset > SIZE_MAX - elf_size || elf_offset + elf_size != content_size ||
        !elf_size)
        return false;

    parsed.inner_elf = content + elf_offset;
    if (!Boot2ValidateInnerElf(parsed.inner_elf, elf_size))
        return false;
    *parts = parsed;
    return true;
}

bool Boot2ComposeFreshStub(const u8 *stub, size_t stub_size,
                           const u8 *inner_elf, size_t inner_elf_size,
                           u8 *output, size_t output_capacity, size_t *output_size) {
    u32 header_size;
    u32 loader_size;
    u32 old_elf_size;

    if (!Boot2ValidateInnerElf(inner_elf, inner_elf_size) || !stub || !output_size ||
        stub_size < 16 ||
        !Boot2ReadU32BE(stub, stub_size, 0, &header_size) ||
        !Boot2ReadU32BE(stub, stub_size, 4, &loader_size) ||
        !Boot2ReadU32BE(stub, stub_size, 8, &old_elf_size) ||
        header_size < 16 || header_size > stub_size || old_elf_size ||
        inner_elf_size > UINT32_MAX)
        return false;

    size_t loader_end = header_size;
    if (loader_end > SIZE_MAX - loader_size)
        return false;
    loader_end += loader_size;
    if (stub_size > loader_end || loader_end > SIZE_MAX - inner_elf_size)
        return false;
    size_t composed_size = loader_end + inner_elf_size;
    if (!output || output_capacity < composed_size)
        return false;

    memcpy(output, stub, header_size);
    Boot2WriteU32BE(output, 8, (u32)inner_elf_size);
    Boot2WriteU32BE(output, 12, 0);
    if (stub_size > header_size)
        memcpy(output + header_size, stub + header_size, stub_size - header_size);
    if (loader_end > stub_size)
        memset(output + stub_size, 0, loader_end - stub_size);
    memcpy(output + loader_end, inner_elf, inner_elf_size);
    *output_size = composed_size;
    return true;
}

#define BOOT2_HEADER_SIZE 0x20u
#define BOOT2_TMD_CONTENT_SIZE_OFFSET 0x1ecu
#define BOOT2_TMD_CONTENT_HASH_OFFSET 0x1f4u
#define BOOT2_TMD_FAKESIGN_SCRATCH_OFFSET 0x1c6u
#define BOOT2_TMD_BOOTMII_MARKER_OFFSET 0x1b1u
#define BOOT2_TMD_BOOTMII_MARKER_SIZE 6u
#define BOOT2_TITLE_ID UINT64_C(0x0000000100000001)

static const u8 Boot2CommonKey[16] = {
    0xeb, 0xe4, 0x2a, 0x22, 0x5e, 0x85, 0x93, 0xe4,
    0x48, 0xd9, 0xc5, 0x45, 0x73, 0x81, 0xaa, 0xf7,
};

static void Boot2ContentIv(u16 content_index, u8 *iv) {
    memset(iv, 0, BOOT2_AES_BLOCK_SIZE);
    iv[0] = (u8)(content_index >> 8);
    iv[1] = (u8)content_index;
}

bool Boot2ParsePackage(const u8 *data, size_t data_size, bool exact,
                       u8 *plaintext, size_t plaintext_capacity,
                       struct Boot2Package *package) {
    struct Boot2Package parsed = { 0 };
    u32 header_size;
    u32 certificate_size;
    u32 ticket_size;
    u32 tmd_size;
    u32 signature_type;
    u64 content_size;
    size_t metadata_size = BOOT2_HEADER_SIZE + BOOT2_CERTIFICATE_SIZE +
                           BOOT2_TICKET_SIZE + BOOT2_TMD_SIZE;

    if (!data || !package ||
        !Boot2ReadU32BE(data, data_size, 0, &header_size) ||
        header_size != BOOT2_HEADER_SIZE ||
        !Boot2ReadU32BE(data, data_size, 4, &parsed.content_offset) ||
        !Boot2ReadU32BE(data, data_size, 8, &certificate_size) ||
        !Boot2ReadU32BE(data, data_size, 12, &ticket_size) ||
        !Boot2ReadU32BE(data, data_size, 16, &tmd_size) ||
        certificate_size != BOOT2_CERTIFICATE_SIZE || ticket_size != BOOT2_TICKET_SIZE ||
        tmd_size != BOOT2_TMD_SIZE ||
        !Boot2RangeValid(data_size, 0, metadata_size))
        return false;

    parsed.header = data;
    parsed.certificates = data + BOOT2_HEADER_SIZE;
    parsed.ticket = parsed.certificates + BOOT2_CERTIFICATE_SIZE;
    parsed.tmd = parsed.ticket + BOOT2_TICKET_SIZE;
    u64 title_id;
    u16 content_count;
    if (!Boot2ReadU32BE(parsed.ticket, BOOT2_TICKET_SIZE, 0, &signature_type) ||
        signature_type != 0x10001 ||
        !Boot2ReadU32BE(parsed.tmd, BOOT2_TMD_SIZE, 0, &signature_type) ||
        signature_type != 0x10001 ||
        !Boot2ReadU64BE(parsed.ticket, BOOT2_TICKET_SIZE, 0x1dc, &title_id) ||
        title_id != BOOT2_TITLE_ID ||
        !Boot2ReadU64BE(parsed.tmd, BOOT2_TMD_SIZE, 0x18c, &title_id) ||
        title_id != BOOT2_TITLE_ID ||
        !Boot2ReadU16BE(parsed.tmd, BOOT2_TMD_SIZE, 0x1de, &content_count) ||
        content_count != 1 ||
        !Boot2ReadU16BE(parsed.tmd, BOOT2_TMD_SIZE, 0x1e8, &parsed.content_index) ||
        !Boot2ReadU64BE(parsed.tmd, BOOT2_TMD_SIZE, BOOT2_TMD_CONTENT_SIZE_OFFSET,
                        &content_size) ||
        !content_size || content_size > SIZE_MAX)
        return false;

    parsed.plaintext_size = (size_t)content_size;
    if (!Boot2AlignUp(parsed.plaintext_size, 16, &parsed.cipher_size) ||
        !Boot2AlignUp(parsed.plaintext_size, 64, &parsed.slot_size) ||
        parsed.content_offset < metadata_size || parsed.content_offset > BOOT2_BLOCK_SIZE ||
        (parsed.content_offset & 0x3f) ||
        parsed.content_offset > SIZE_MAX - parsed.slot_size)
        return false;
    size_t package_size = parsed.content_offset + parsed.slot_size;
    if (package_size > data_size || (exact && package_size != data_size) ||
        parsed.cipher_size > plaintext_capacity || !plaintext)
        return false;

    if (parsed.ticket[0x1f1] != 0)
        return false;

    u8 encrypted_key[16] __attribute__((aligned(32)));
    u8 title_key[16] __attribute__((aligned(32)));
    u8 title_key_iv[16] __attribute__((aligned(32)));
    u8 content_iv[16] __attribute__((aligned(32)));
    memcpy(encrypted_key, parsed.ticket + 0x1bf, sizeof(encrypted_key));
    memset(title_key_iv, 0, sizeof(title_key_iv));
    memcpy(title_key_iv, parsed.ticket + 0x1dc, 8);
    if (!Boot2Aes128CbcDecrypt(Boot2CommonKey, title_key_iv, encrypted_key,
                               title_key, sizeof(title_key))) {
        memset(encrypted_key, 0, sizeof(encrypted_key));
        memset(title_key, 0, sizeof(title_key));
        return false;
    }

    Boot2ContentIv(parsed.content_index, content_iv);
    parsed.encrypted_slot = data + parsed.content_offset;
    bool decrypted = Boot2Aes128CbcDecrypt(title_key, content_iv,
                                            parsed.encrypted_slot, plaintext,
                                            parsed.cipher_size);
    memset(encrypted_key, 0, sizeof(encrypted_key));
    if (!decrypted) {
        memset(title_key, 0, sizeof(title_key));
        return false;
    }

    parsed.raw = data;
    parsed.raw_size = package_size;
    parsed.plaintext = plaintext;
    memcpy(parsed.title_key, title_key, sizeof(parsed.title_key));
    memset(title_key, 0, sizeof(title_key));
    if (!Boot2ReadU16BE(parsed.tmd, BOOT2_TMD_SIZE, 0x1dc, &parsed.title_version) ||
        !Boot2ReadU64BE(parsed.tmd, BOOT2_TMD_SIZE, 0x184, &parsed.system_version))
        return false;

    u8 content_hash[BOOT2_SHA1_SIZE];
    if (!Boot2Sha1(parsed.plaintext, parsed.plaintext_size, content_hash))
        return false;
    parsed.content_hash_matches =
        !memcmp(content_hash, parsed.tmd + BOOT2_TMD_CONTENT_HASH_OFFSET, sizeof(content_hash));
    parsed.ticket_signature =
        Boot2VerifyChain(parsed.ticket, BOOT2_TICKET_SIZE,
                         parsed.certificates, BOOT2_CERTIFICATE_SIZE);
    parsed.tmd_signature =
        Boot2VerifyChain(parsed.tmd, BOOT2_TMD_SIZE,
                         parsed.certificates, BOOT2_CERTIFICATE_SIZE);
    *package = parsed;
    return true;
}

static bool Boot2ValidateContent(const struct Boot2Package *package,
                                 struct Boot2ArmbootParts *parts) {
    if (!package->content_hash_matches)
        return false;
    for (size_t index = package->plaintext_size; index < package->cipher_size; index++) {
        if (package->plaintext[index] != 0)
            return false;
    }
    for (size_t index = package->cipher_size; index < package->slot_size; index++) {
        if (package->encrypted_slot[index] != 0)
            return false;
    }
    return Boot2ParseArmboot(package->plaintext, package->plaintext_size, parts);
}

static bool Boot2ValidateStockDonorParts(const struct Boot2Package *package,
                                         struct Boot2ArmbootParts *parts) {
    return package && package->ticket_signature == BOOT2_SIGNATURE_OFFICIAL &&
           package->tmd_signature == BOOT2_SIGNATURE_OFFICIAL &&
           Boot2ValidateContent(package, parts);
}

bool Boot2ValidateStockDonor(const struct Boot2Package *package) {
    struct Boot2ArmbootParts parts;
    return Boot2ValidateStockDonorParts(package, &parts);
}

bool Boot2VerifyModifiedPackage(const struct Boot2Package *package,
                                struct Boot2PackageReport *report) {
    struct Boot2ArmbootParts parts;
    u8 tmd_hash[BOOT2_SHA1_SIZE];

    if (!package || !report)
        return false;
    for (size_t index = 0x14; index < BOOT2_HEADER_SIZE; index++) {
        if (package->header[index] != 0)
            return false;
    }
    for (size_t index = 4; index < BOOT2_RSA2048_HEADER_SIZE; index++) {
        if (package->tmd[index] != 0)
            return false;
    }
    if (package->ticket_signature != BOOT2_SIGNATURE_OFFICIAL ||
        package->tmd_signature != BOOT2_SIGNATURE_FAKESIGNED ||
        !Boot2Sha1(package->tmd + BOOT2_RSA2048_HEADER_SIZE,
                   BOOT2_TMD_SIZE - BOOT2_RSA2048_HEADER_SIZE, tmd_hash) ||
        tmd_hash[0] != 0 || !Boot2ValidateContent(package, &parts) || parts.argument != 0)
        return false;

    memset(report, 0, sizeof(*report));
    report->package_size = package->raw_size;
    report->plaintext_size = package->plaintext_size;
    report->loader_size = parts.loader_size;
    report->inner_elf_size = parts.elf_size;
    report->title_version = package->title_version;
    report->system_version = package->system_version;
    report->fakesign_scratch = package->tmd[BOOT2_TMD_FAKESIGN_SCRATCH_OFFSET] |
        (u16)package->tmd[BOOT2_TMD_FAKESIGN_SCRATCH_OFFSET + 1] << 8;
    memcpy(report->content_sha1, package->tmd + BOOT2_TMD_CONTENT_HASH_OFFSET,
           sizeof(report->content_sha1));
    return true;
}

static bool Boot2FakesignTmd(u8 *tmd, struct Boot2CryptoStatus *status) {
    memset(tmd + 4, 0, BOOT2_RSA2048_HEADER_SIZE - 4);
    for (u32 scratch = 0; scratch <= UINT16_MAX; scratch++) {
        tmd[BOOT2_TMD_FAKESIGN_SCRATCH_OFFSET] = (u8)scratch;
        tmd[BOOT2_TMD_FAKESIGN_SCRATCH_OFFSET + 1] = (u8)(scratch >> 8);
        u8 hash[BOOT2_SHA1_SIZE];
        if (!Boot2Sha1Status(tmd + BOOT2_RSA2048_HEADER_SIZE,
                             BOOT2_TMD_SIZE - BOOT2_RSA2048_HEADER_SIZE,
                             hash, status))
            return false;
        if (hash[0] == 0)
            return true;
    }
    return false;
}

static bool Boot2VerifyDonorFields(const struct Boot2Package *donor,
                                   const struct Boot2Package *candidate) {
    struct Boot2ArmbootParts donor_parts;
    struct Boot2ArmbootParts candidate_parts;

    if (memcmp(donor->header, candidate->header, BOOT2_HEADER_SIZE) ||
        memcmp(donor->certificates, candidate->certificates, BOOT2_CERTIFICATE_SIZE) ||
        memcmp(donor->ticket, candidate->ticket, BOOT2_TICKET_SIZE) ||
        !Boot2ParseArmboot(donor->plaintext, donor->plaintext_size, &donor_parts) ||
        !Boot2ParseArmboot(candidate->plaintext, candidate->plaintext_size, &candidate_parts) ||
        donor_parts.elf_size != candidate_parts.elf_size ||
        memcmp(donor_parts.inner_elf, candidate_parts.inner_elf, donor_parts.elf_size))
        return false;

    for (size_t index = 0; index < BOOT2_TMD_SIZE; index++) {
        bool signature = index >= 4 && index < BOOT2_RSA2048_HEADER_SIZE;
        bool scratch = index >= BOOT2_TMD_FAKESIGN_SCRATCH_OFFSET &&
                       index < BOOT2_TMD_FAKESIGN_SCRATCH_OFFSET + 2;
        bool size = index >= BOOT2_TMD_CONTENT_SIZE_OFFSET &&
                    index < BOOT2_TMD_CONTENT_SIZE_OFFSET + 8;
        bool hash = index >= BOOT2_TMD_CONTENT_HASH_OFFSET &&
                    index < BOOT2_TMD_CONTENT_HASH_OFFSET + BOOT2_SHA1_SIZE;
        bool marker = index >= BOOT2_TMD_BOOTMII_MARKER_OFFSET &&
                      index < BOOT2_TMD_BOOTMII_MARKER_OFFSET + BOOT2_TMD_BOOTMII_MARKER_SIZE;
        if (!(signature || scratch || size || hash || marker) &&
            donor->tmd[index] != candidate->tmd[index])
            return false;
    }
    return true;
}

const char *Boot2BuildStageName(enum Boot2BuildStage stage) {
    switch (stage) {
        case BOOT2_BUILD_STAGE_NONE: return "none";
        case BOOT2_BUILD_STAGE_INPUT: return "input validation";
        case BOOT2_BUILD_STAGE_DONOR_VALIDATION: return "stock donor validation";
        case BOOT2_BUILD_STAGE_STUB_COMPOSITION: return "fresh stub composition";
        case BOOT2_BUILD_STAGE_SIZE_CALCULATION: return "package size calculation";
        case BOOT2_BUILD_STAGE_CONTENT_HASH: return "candidate content hashing";
        case BOOT2_BUILD_STAGE_FAKESIGN: return "TMD fakesigning";
        case BOOT2_BUILD_STAGE_AES_ENCRYPTION: return "candidate AES encryption";
        case BOOT2_BUILD_STAGE_CANDIDATE_PARSE: return "candidate parsing/decryption";
        case BOOT2_BUILD_STAGE_CANDIDATE_VERIFICATION: return "modified-package verification";
        case BOOT2_BUILD_STAGE_DONOR_PRESERVATION: return "donor-field preservation";
        default: return "unknown";
    }
}

static bool Boot2BuildFail(struct Boot2BuildError *error,
                           enum Boot2BuildStage stage) {
    if (error)
        error->stage = stage;
    return false;
}

static bool Boot2BuildCryptoFail(struct Boot2BuildError *error,
                                 enum Boot2BuildStage stage,
                                 const struct Boot2CryptoStatus *status) {
    if (error) {
        error->stage = stage;
        if (status) {
            error->crypto_init_result = status->init_result;
            error->crypto_operation_result = status->operation_result;
            error->crypto_close_result = status->close_result;
        }
    }
    return false;
}

bool Boot2BuildPackage(const struct Boot2Package *donor,
                       const u8 *stub, size_t stub_size,
                       u8 *output, size_t output_capacity, size_t *output_size,
                       u8 *plaintext, size_t plaintext_capacity,
                       struct Boot2Package *candidate,
                       struct Boot2PackageReport *report,
                       struct Boot2BuildError *error) {
    struct Boot2ArmbootParts donor_parts;
    struct Boot2Package parsed;
    struct Boot2PackageReport parsed_report;
    struct Boot2CryptoStatus crypto_status;
    u8 tmd[BOOT2_TMD_SIZE];
    size_t composed_size;

    if (error)
        memset(error, 0, sizeof(*error));
    if (!donor || !output || !output_size || !plaintext || !candidate || !report)
        return Boot2BuildFail(error, BOOT2_BUILD_STAGE_INPUT);
    if (!Boot2ValidateStockDonorParts(donor, &donor_parts))
        return Boot2BuildFail(error, BOOT2_BUILD_STAGE_DONOR_VALIDATION);
    if (!Boot2ComposeFreshStub(stub, stub_size, donor_parts.inner_elf,
                               donor_parts.elf_size, plaintext, plaintext_capacity,
                               &composed_size))
        return Boot2BuildFail(error, BOOT2_BUILD_STAGE_STUB_COMPOSITION);

    size_t cipher_size;
    size_t slot_size;
    if (!Boot2AlignUp(composed_size, 16, &cipher_size) ||
        !Boot2AlignUp(composed_size, 64, &slot_size) ||
        cipher_size > plaintext_capacity ||
        donor->content_offset > SIZE_MAX - slot_size)
        return Boot2BuildFail(error, BOOT2_BUILD_STAGE_SIZE_CALCULATION);
    size_t package_size = donor->content_offset + slot_size;
    if (package_size > BOOT2_MAX_PACKAGE_SIZE || package_size > output_capacity)
        return Boot2BuildFail(error, BOOT2_BUILD_STAGE_SIZE_CALCULATION);

    memcpy(tmd, donor->tmd, sizeof(tmd));
    memcpy(tmd + BOOT2_TMD_BOOTMII_MARKER_OFFSET, "YBM1.4",
           BOOT2_TMD_BOOTMII_MARKER_SIZE);
    Boot2WriteU64BE(tmd, BOOT2_TMD_CONTENT_SIZE_OFFSET, composed_size);
    u8 content_hash[BOOT2_SHA1_SIZE];
    if (!Boot2Sha1Status(plaintext, composed_size, content_hash, &crypto_status))
        return Boot2BuildCryptoFail(error, BOOT2_BUILD_STAGE_CONTENT_HASH,
                                    &crypto_status);
    memcpy(tmd + BOOT2_TMD_CONTENT_HASH_OFFSET, content_hash, sizeof(content_hash));
    if (!Boot2FakesignTmd(tmd, &crypto_status))
        return Boot2BuildCryptoFail(error, BOOT2_BUILD_STAGE_FAKESIGN,
                                    &crypto_status);

    memset(output, 0, package_size);
    memcpy(output, donor->header, BOOT2_HEADER_SIZE);
    memcpy(output + BOOT2_HEADER_SIZE, donor->certificates, BOOT2_CERTIFICATE_SIZE);
    memcpy(output + BOOT2_HEADER_SIZE + BOOT2_CERTIFICATE_SIZE,
           donor->ticket, BOOT2_TICKET_SIZE);
    memcpy(output + BOOT2_HEADER_SIZE + BOOT2_CERTIFICATE_SIZE + BOOT2_TICKET_SIZE,
           tmd, BOOT2_TMD_SIZE);
    if (cipher_size > composed_size)
        memset(plaintext + composed_size, 0, cipher_size - composed_size);

    u8 content_iv[BOOT2_AES_BLOCK_SIZE] __attribute__((aligned(32)));
    Boot2ContentIv(donor->content_index, content_iv);
    if (!Boot2Aes128CbcEncryptStatus(donor->title_key, content_iv, plaintext,
                                     output + donor->content_offset, cipher_size,
                                     &crypto_status))
        return Boot2BuildCryptoFail(error, BOOT2_BUILD_STAGE_AES_ENCRYPTION,
                                    &crypto_status);

    if (!Boot2ParsePackage(output, package_size, true, plaintext,
                           plaintext_capacity, &parsed))
        return Boot2BuildFail(error, BOOT2_BUILD_STAGE_CANDIDATE_PARSE);
    if (!Boot2VerifyModifiedPackage(&parsed, &parsed_report))
        return Boot2BuildFail(error, BOOT2_BUILD_STAGE_CANDIDATE_VERIFICATION);
    if (!Boot2VerifyDonorFields(donor, &parsed))
        return Boot2BuildFail(error, BOOT2_BUILD_STAGE_DONOR_PRESERVATION);

    *candidate = parsed;
    *report = parsed_report;
    *output_size = package_size;
    return true;
}

static bool Boot2AllBytesEqual(const u8 *data, size_t size, u8 expected) {
    for (size_t index = 0; index < size; index++) {
        if (data[index] != expected)
            return false;
    }
    return true;
}

const char *Boot2ValidateFixedLayout(const u8 *physical, size_t physical_size,
                                     const struct Boot2Layout *layout,
                                     u32 *new_generation) {
    static const u8 good_blocks[] = { 1, 2, 3, 4, 7, 6 };
    static const u8 target_and_backup[] = { 3, 4, 7, 6 };
    const struct Boot2Copy *primary = NULL;
    const struct Boot2Copy *backup = NULL;

    if (!physical || physical_size != BOOT2_PHYSICAL_BOOT_SIZE ||
        !layout || !new_generation)
        return "invalid fixed-layout planning input";
    if (!layout->has_newest_map)
        return "no valid boot2 map was found";
    if (layout->newest_map.generation < 2)
        return "the newest boot2 map is older than generation 2";
    if (layout->newest_map.generation == UINT32_MAX)
        return "the boot2 map generation would wrap";
    for (size_t index = 0; index < layout->map_count; index++) {
        const struct Boot2Map *map = &layout->maps[index];
        if (map->generation == layout->newest_map.generation &&
            memcmp(map->states, layout->newest_map.states, BOOT2_MAP_STATE_SIZE))
            return "conflicting newest boot2 maps have the same generation";
    }
    for (size_t index = 0; index < layout->copy_count; index++) {
        const struct Boot2Copy *copy = &layout->copies[index];
        if (copy->primary && copy->first == BOOT2_DONOR_FIRST_BLOCK &&
            copy->second == BOOT2_DONOR_SECOND_BLOCK)
            primary = copy;
        if (copy->backup && copy->first == BOOT2_BACKUP_FIRST_BLOCK &&
            copy->second == BOOT2_BACKUP_SECOND_BLOCK)
            backup = copy;
    }
    if (!primary)
        return "the supported stock primary 1 -> 2 was not found";
    if (!backup)
        return "the supported stock backup 7 -> 6 was not found";

    for (size_t index = 0; index < sizeof(good_blocks); index++) {
        u8 block = good_blocks[index];
        for (u32 page = 0; page < 2; page++) {
            size_t physical_page = block * BOOT2_PAGES_PER_BLOCK + page;
            u8 marker = physical[physical_page * BOOT2_PHYSICAL_PAGE_SIZE +
                                 BOOT2_PAGE_SIZE];
            if (marker != 0xff)
                return "a required boot block has a physical bad-block marker";
        }
    }

    for (size_t index = 0; index < sizeof(target_and_backup); index++) {
        if (layout->newest_map.states[target_and_backup[index]] != 0)
            return "a target or backup block is unusable in the newest map";
    }
    for (u8 block = BOOT2_TARGET_FIRST_BLOCK;
         block <= BOOT2_TARGET_SECOND_BLOCK; block++) {
        const u8 *data = physical + block * BOOT2_PHYSICAL_BLOCK_SIZE;
        if (!Boot2AllBytesEqual(data, BOOT2_PHYSICAL_BLOCK_SIZE, 0xff))
            return "target blocks 3 and 4 must both be completely erased";
    }

    *new_generation = layout->newest_map.generation + 1;
    return NULL;
}

bool Boot2BuildReplacement(const u8 *package, size_t package_size,
                           const struct Boot2Map *newest, u32 new_generation,
                           u8 *replacement, size_t replacement_capacity,
                           struct Boot2Map *expected_map) {
    struct Boot2Map expected;
    u8 record[BOOT2_MAP_RECORD_SIZE];
    u8 page[BOOT2_PAGE_SIZE];

    if (!package || !newest || !replacement || !expected_map ||
        package_size > BOOT2_MAX_INSTALL_PACKAGE_SIZE ||
        replacement_capacity < BOOT2_REPLACEMENT_SIZE ||
        new_generation <= newest->generation)
        return false;

    memcpy(expected.states, newest->states, BOOT2_MAP_STATE_SIZE);
    static const u8 usable_blocks[] = { 3, 4, 7, 6 };
    for (size_t index = 0; index < sizeof(usable_blocks); index++) {
        if (expected.states[usable_blocks[index]] != 0)
            return false;
    }
    expected.block = BOOT2_TARGET_SECOND_BLOCK;
    expected.record = 0;
    expected.generation = new_generation;
    expected.states[BOOT2_DONOR_FIRST_BLOCK] = 1;
    expected.states[BOOT2_DONOR_SECOND_BLOCK] = 1;
    if (!Boot2EncodeMapRecord(new_generation, expected.states, record))
        return false;

    for (size_t page_number = 0;
         page_number < 2 * BOOT2_PAGES_PER_BLOCK; page_number++) {
        size_t data_offset = page_number * BOOT2_PAGE_SIZE;
        u8 *output = replacement + page_number * BOOT2_PHYSICAL_PAGE_SIZE;
        memset(page, 0, sizeof(page));
        if (data_offset < package_size) {
            size_t remaining = package_size - data_offset;
            size_t count = remaining < BOOT2_PAGE_SIZE ? remaining : BOOT2_PAGE_SIZE;
            memcpy(page, package + data_offset, count);
        }
        if (data_offset == BOOT2_MAP_OFFSET_IN_PAIR) {
            for (size_t index = 0; index < 3; index++) {
                memcpy(page + index * BOOT2_MAP_RECORD_SIZE, record,
                       sizeof(record));
            }
        }
        memcpy(output, page, sizeof(page));
        if (!Boot2ProgrammedSpare(page, sizeof(page), output + BOOT2_PAGE_SIZE))
            return false;
    }

    *expected_map = expected;
    return true;
}

static void Boot2ApplyReplacement(const u8 *replacement, u8 *simulated) {
    size_t target_page = BOOT2_TARGET_FIRST_BLOCK * BOOT2_PAGES_PER_BLOCK;
    for (size_t page = 0; page < 2 * BOOT2_PAGES_PER_BLOCK; page++) {
        memcpy(simulated + (target_page + page) * BOOT2_PHYSICAL_PAGE_SIZE,
               replacement + page * BOOT2_PHYSICAL_PAGE_SIZE,
               BOOT2_PHYSICAL_PAGE_SIZE);
    }
}

static bool Boot2MapsEqual(const struct Boot2Map *left,
                           const struct Boot2Map *right) {
    return left->block == right->block && left->record == right->record &&
           left->generation == right->generation &&
           !memcmp(left->states, right->states, BOOT2_MAP_STATE_SIZE);
}

bool Boot2VerifyPlannedLayout(const struct Boot2InstallPlan *plan,
                              const u8 *simulated, size_t simulated_size) {
    struct Boot2Layout layout;
    const struct Boot2Copy *primary = NULL;
    const struct Boot2Copy *old = NULL;
    const struct Boot2Copy *backup = NULL;
    u8 spare[BOOT2_SPARE_SIZE];

    if (!plan || !plan->source_physical || !plan->replacement || !simulated ||
        simulated_size != BOOT2_PHYSICAL_BOOT_SIZE ||
        plan->old_generation == UINT32_MAX ||
        plan->new_generation != plan->old_generation + 1 ||
        plan->expected_map.block != BOOT2_TARGET_SECOND_BLOCK ||
        plan->expected_map.record != 0 ||
        plan->expected_map.generation != plan->new_generation)
        return false;

    for (size_t page = 0; page < BOOT2_BLOCK_COUNT * BOOT2_PAGES_PER_BLOCK; page++) {
        size_t block = page / BOOT2_PAGES_PER_BLOCK;
        const u8 *actual = simulated + page * BOOT2_PHYSICAL_PAGE_SIZE;
        const u8 *expected;
        if (block == BOOT2_TARGET_FIRST_BLOCK ||
            block == BOOT2_TARGET_SECOND_BLOCK) {
            size_t replacement_page = page -
                BOOT2_TARGET_FIRST_BLOCK * BOOT2_PAGES_PER_BLOCK;
            expected = plan->replacement +
                       replacement_page * BOOT2_PHYSICAL_PAGE_SIZE;
            if (!Boot2ProgrammedSpare(expected, BOOT2_PAGE_SIZE, spare) ||
                memcmp(expected + BOOT2_PAGE_SIZE, spare, BOOT2_SPARE_SIZE))
                return false;
        }
        else {
            expected = plan->source_physical + page * BOOT2_PHYSICAL_PAGE_SIZE;
        }
        if (memcmp(actual, expected, BOOT2_PHYSICAL_PAGE_SIZE))
            return false;
    }

    if (!Boot2ScanPhysicalLayout(simulated, simulated_size, &layout) ||
        !layout.has_newest_map ||
        !Boot2MapsEqual(&layout.newest_map, &plan->expected_map) ||
        layout.forward_chain_count < 2 || layout.backward_chain_count < 2 ||
        layout.forward_chain[0] != BOOT2_TARGET_FIRST_BLOCK ||
        layout.forward_chain[1] != BOOT2_TARGET_SECOND_BLOCK ||
        layout.backward_chain[0] != BOOT2_BACKUP_FIRST_BLOCK ||
        layout.backward_chain[1] != BOOT2_BACKUP_SECOND_BLOCK)
        return false;

    for (size_t index = 0; index < layout.copy_count; index++) {
        const struct Boot2Copy *copy = &layout.copies[index];
        if (copy->first == BOOT2_TARGET_FIRST_BLOCK &&
            copy->second == BOOT2_TARGET_SECOND_BLOCK && !primary)
            primary = copy;
        if (copy->first == BOOT2_DONOR_FIRST_BLOCK &&
            copy->second == BOOT2_DONOR_SECOND_BLOCK && !old)
            old = copy;
        if (copy->first == BOOT2_BACKUP_FIRST_BLOCK &&
            copy->second == BOOT2_BACKUP_SECOND_BLOCK && !backup)
            backup = copy;
    }
    return primary && primary->primary && !primary->map_marked_unusable &&
           old && old->map_marked_unusable && !old->primary &&
           backup && backup->backup && !backup->map_marked_unusable;
}

const char *Boot2PlanInstallation(const u8 *physical, size_t physical_size,
                                  const struct Boot2Layout *layout,
                                  const u8 *candidate, size_t candidate_size,
                                  u8 *replacement, size_t replacement_capacity,
                                  u8 *simulated, size_t simulated_capacity,
                                  struct Boot2InstallPlan *plan) {
    if (!plan)
        return "invalid installation-plan output";
    memset(plan, 0, sizeof(*plan));
    if (!physical || physical_size != BOOT2_PHYSICAL_BOOT_SIZE ||
        !layout || !layout->has_newest_map ||
        layout->newest_map.generation == UINT32_MAX ||
        !replacement || replacement_capacity < BOOT2_REPLACEMENT_SIZE ||
        !simulated || simulated_capacity != BOOT2_PHYSICAL_BOOT_SIZE)
        return "invalid installation-planning input";

    u32 new_generation = layout->newest_map.generation + 1;
    if (!Boot2BuildReplacement(candidate, candidate_size, &layout->newest_map,
                               new_generation, replacement, replacement_capacity,
                               &plan->expected_map))
        return "failed to construct the 128-page replacement plan";

    plan->source_physical = physical;
    plan->replacement = replacement;
    plan->old_generation = layout->newest_map.generation;
    plan->new_generation = new_generation;
    memcpy(simulated, physical, BOOT2_PHYSICAL_BOOT_SIZE);
    Boot2ApplyReplacement(replacement, simulated);
    if (!Boot2VerifyPlannedLayout(plan, simulated, simulated_capacity)) {
        memset(plan, 0, sizeof(*plan));
        return "the simulated final boot-block layout failed verification";
    }
    return NULL;
}
