#ifndef GRAMMAR_MUTATOR_H
#define GRAMMAR_MUTATOR_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * LLVMFuzzerCustomMutator - Official libFuzzer hook for structure-aware mutation.
 * Replaces default byte bit-flipping with grammar-preserving AST mutations.
 */
size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed);

/*
 * LLVMFuzzerCustomCrossOver - Official libFuzzer hook for multi-seed splicing.
 */
size_t LLVMFuzzerCustomCrossOver(const uint8_t *Data1, size_t Size1,
                                 const uint8_t *Data2, size_t Size2,
                                 uint8_t *Out, size_t MaxOutSize,
                                 unsigned int Seed);

#ifdef __cplusplus
}
#endif

#endif /* GRAMMAR_MUTATOR_H */
