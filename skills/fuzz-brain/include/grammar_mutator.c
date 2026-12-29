#include "grammar_mutator.h"
#include <stdlib.h>
#include <string.h>

static const char *BOUNDARY_STRINGS[] = {
    "-1", "0", "1", "2147483647", "-2147483648", "4294967295",
    "%s%s%s%n", "%x%x%x%x", "%99999999d", "NaN", "Infinity",
    "\\u0000", "\\ud800\\udc00"
};
#define NUM_BOUNDARY_STRINGS (sizeof(BOUNDARY_STRINGS) / sizeof(BOUNDARY_STRINGS[0]))

// Fast pseudo-random generator seeded by libFuzzer
static uint32_t fast_rand(unsigned int *seed) {
    *seed = (*seed * 1103515245 + 12345) & 0x7fffffff;
    return *seed;
}

// Strategy 1: Replace numbers in text (JSON/XML/SQL) with boundary values
static size_t mutate_number_token(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int *seed) {
    if (Size == 0) return Size;
    
    // Find a digit
    size_t start = 0;
    int found = 0;
    for (size_t i = 0; i < Size; i++) {
        if (Data[i] >= '0' && Data[i] <= '9') {
            start = i;
            found = 1;
            break;
        }
    }
    if (!found) return Size;

    size_t end = start;
    while (end < Size && (Data[end] >= '0' && Data[end] <= '9')) {
        end++;
    }

    const char *replacement = BOUNDARY_STRINGS[fast_rand(seed) % NUM_BOUNDARY_STRINGS];
    size_t rep_len = strlen(replacement);
    size_t orig_len = end - start;

    if (Size - orig_len + rep_len > MaxSize) {
        return Size; // Buffer cannot accommodate replacement
    }

    // Shift memory and insert
    memmove(Data + start + rep_len, Data + end, Size - end);
    memcpy(Data + start, replacement, rep_len);
    return Size - orig_len + rep_len;
}

// Strategy 2: Duplicate bracket or nesting element
static size_t mutate_duplicate_nesting(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int *seed) {
    (void)seed;
    if (Size < 4 || Size + 1 > MaxSize) return Size;

    // Look for '{', '[', or '<'
    for (size_t i = 0; i < Size - 1; i++) {
        if (Data[i] == '{' || Data[i] == '[' || Data[i] == '<') {
            memmove(Data + i + 2, Data + i + 1, Size - i - 1);
            Data[i+1] = Data[i];
            return Size + 1;
        }
    }
    return Size;
}

// Strategy 3: In-place byte or integer swap
static size_t mutate_binary_field(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int *seed) {
    (void)MaxSize;
    if (Size < 4) return Size;
    size_t pos = fast_rand(seed) % (Size - 3);
    
    uint32_t magic_values[] = { 0, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFF };
    uint32_t val = magic_values[fast_rand(seed) % 5];
    memcpy(Data + pos, &val, 4);
    return Size;
}

// Strategy 4: Structure-preserving HTTP frame header/body splice & CRLF fuzzing
static size_t mutate_http_frame(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int *seed) {
    static const char *HDR_INJECTS[] = {
        "\r\nTransfer-Encoding: chunked",
        "\r\nX-Original-URL: /admin",
        "\r\nContent-Length: 0"
    };
    const char *needle = "\r\n\r\n";
    /* Locate end of the request/status line so headers are always inserted inside the header block, before \r\n\r\n. */
    size_t hdr_start = 0;
    for (size_t k = 0; k + 2 <= Size; k++) {
        if (Data[k] == '\r' && Data[k + 1] == '\n') {
            hdr_start = k;
            break;
        }
    }
    if (hdr_start == 0) return Size;
    for (size_t i = hdr_start; i + 4 <= Size; i++) {
        if (memcmp(Data + i, needle, 4) == 0) {
            const char *ins = HDR_INJECTS[fast_rand(seed) % 3];
            size_t ilen = strlen(ins);
            if (Size + ilen > MaxSize) return Size;
            memmove(Data + i + ilen, Data + i, Size - i);
            memcpy(Data + i, ins, ilen);
            return Size + ilen;
        }
    }
    return Size;
}

// Strategy 5: TLV header Type/Length boundary corruption preserving payload chunk
static size_t mutate_tlv_frame(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int *seed) {
    if (Size < 4) return Size;
    size_t hdr = fast_rand(seed) % (Size - 3);
    Data[hdr] ^= (uint8_t)(fast_rand(seed) & 0xff);
    uint16_t lengths[] = { 0x0000, 0xFFFF, 0x7FFF, 0x0400 };
    uint16_t len_val = lengths[fast_rand(seed) % 4];
    memcpy(Data + hdr + 1, &len_val, 2);
    if (Size > 8 && Size * 2 <= MaxSize) {
        size_t chunk_len = Size / 2;
        memcpy(Data + Size, Data, chunk_len);
        return Size + chunk_len;
    }
    return Size;
}

// Strategy 6: AST-aware balanced JSON/XML subtree duplication or splice
static size_t mutate_ast_subtree(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int *seed) {
    (void)seed;
    for (size_t i = 0; i < Size; i++) {
        if (Data[i] == '{' || Data[i] == '[') {
            char open = (char)Data[i];
            char close = (open == '{') ? '}' : ']';
            int depth = 0;
            for (size_t j = i; j < Size; j++) {
                if (Data[j] == open) depth++;
                else if (Data[j] == close) {
                    depth--;
                    if (depth == 0) {
                        size_t sub_len = (j - i) + 1;
                        if (Size + sub_len + 1 <= MaxSize && sub_len >= 2) {
                            memmove(Data + j + 2 + sub_len, Data + j + 1, Size - (j + 1));
                            Data[j + 1] = ',';
                            memcpy(Data + j + 2, Data + i, sub_len);
                            return Size + sub_len + 1;
                        }
                        break;
                    }
                }
            }
            break;
        }
    }
    return Size;
}

size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {
    if (!Data || Size == 0 || MaxSize == 0 || Size > MaxSize) return 0;
    unsigned int current_seed = Seed;

    int strategy = fast_rand(&current_seed) % 6;
    size_t new_size = Size;

    switch (strategy) {
        case 0:
            new_size = mutate_number_token(Data, Size, MaxSize, &current_seed);
            break;
        case 1:
            new_size = mutate_duplicate_nesting(Data, Size, MaxSize, &current_seed);
            break;
        case 2:
            new_size = mutate_binary_field(Data, Size, MaxSize, &current_seed);
            break;
        case 3:
            new_size = mutate_http_frame(Data, Size, MaxSize, &current_seed);
            break;
        case 4:
            new_size = mutate_tlv_frame(Data, Size, MaxSize, &current_seed);
            break;
        case 5:
            new_size = mutate_ast_subtree(Data, Size, MaxSize, &current_seed);
            break;
    }

    // Fallback: slight byte tweak if size did not change
    if (new_size == Size && Size > 0) {
        size_t idx = fast_rand(&current_seed) % Size;
        Data[idx] ^= (uint8_t)(1 << (fast_rand(&current_seed) % 8));
    }

    return new_size;
}

static int find_balanced_span(const uint8_t *buf, size_t len, unsigned int *seed, size_t *out_start, size_t *out_end) {
    if (!buf || len < 2) return 0;
    size_t offset = fast_rand(seed) % len;
    for (size_t k = 0; k < len; k++) {
        size_t i = (offset + k) % len;
        if (buf[i] == '{' || buf[i] == '[') {
            char open = (char)buf[i];
            char close = (open == '{') ? '}' : ']';
            int depth = 0;
            for (size_t j = i; j < len; j++) {
                if (buf[j] == open) depth++;
                else if (buf[j] == close && --depth == 0) {
                    *out_start = i;
                    *out_end = j + 1;
                    return 1;
                }
            }
        }
    }
    return 0;
}

size_t LLVMFuzzerCustomCrossOver(const uint8_t *Data1, size_t Size1,
                                 const uint8_t *Data2, size_t Size2,
                                 uint8_t *Out, size_t MaxOutSize,
                                 unsigned int Seed) {
    if (Size1 == 0 && Size2 == 0) return 0;
    if (Size1 == 0) {
        size_t s = Size2 < MaxOutSize ? Size2 : MaxOutSize;
        memcpy(Out, Data2, s);
        return s;
    }
    if (Size2 == 0) {
        size_t s = Size1 < MaxOutSize ? Size1 : MaxOutSize;
        memcpy(Out, Data1, s);
        return s;
    }

    unsigned int current_seed = Seed;
    // AST subtree crossover for structured inputs (JSON/array blocks): replace a balanced subtree in Data1 with one from Data2
    size_t s1 = 0, e1 = 0, s2 = 0, e2 = 0;
    if (find_balanced_span(Data1, Size1, &current_seed, &s1, &e1) &&
        find_balanced_span(Data2, Size2, &current_seed, &s2, &e2)) {
        size_t prefix_len = s1;
        size_t mid_len = e2 - s2;
        size_t suffix_len = Size1 - e1;
        if (prefix_len + mid_len + suffix_len <= MaxOutSize) {
            memcpy(Out, Data1, prefix_len);
            memcpy(Out + prefix_len, Data2 + s2, mid_len);
            memcpy(Out + prefix_len + mid_len, Data1 + e1, suffix_len);
            return prefix_len + mid_len + suffix_len;
        }
    }

    size_t split1 = fast_rand(&current_seed) % Size1;
    size_t split2 = fast_rand(&current_seed) % Size2;

    size_t len1 = split1;
    size_t len2 = Size2 - split2;

    if (len1 + len2 > MaxOutSize) {
        len2 = (MaxOutSize > len1) ? (MaxOutSize - len1) : 0;
    }

    memcpy(Out, Data1, len1);
    if (len2 > 0) {
        memcpy(Out + len1, Data2 + split2, len2);
    }

    return len1 + len2;
}
