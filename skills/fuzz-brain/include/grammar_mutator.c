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
    if (Size < 4 || Size + 8 > MaxSize) return Size;

    // Look for '{', '[', or '<'
    for (size_t i = 0; i < Size - 1; i++) {
        if (Data[i] == '{' || Data[i] == '[' || Data[i] == '<') {
            memmove(Data + i + 2, Data + i, Size - i);
            Data[i+1] = Data[i];
            return Size + 1;
        }
    }
    return Size;
}

// Strategy 3: In-place byte or integer swap
static size_t mutate_binary_field(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int *seed) {
    if (Size < 4) return Size;
    size_t pos = fast_rand(seed) % (Size - 3);
    
    uint32_t magic_values[] = { 0, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFF };
    uint32_t val = magic_values[fast_rand(seed) % 5];
    memcpy(Data + pos, &val, 4);
    return Size;
}

size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {
    if (Size == 0) return 0;
    unsigned int current_seed = Seed;

    int strategy = fast_rand(&current_seed) % 3;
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
    }

    // Fallback: slight byte tweak if size did not change
    if (new_size == Size && Size > 0) {
        size_t idx = fast_rand(&current_seed) % Size;
        Data[idx] ^= (uint8_t)(1 << (fast_rand(&current_seed) % 8));
    }

    return new_size;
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
