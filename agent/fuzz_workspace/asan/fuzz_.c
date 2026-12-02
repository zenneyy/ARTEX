#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 1) {
        return 0;
    }

    ((Data + 0), Size >= 0 ? (Size - 0) : 0);

    return 0;
}

#ifdef __cplusplus
}
#endif


#if defined(ARTEX_STANDALONE_RUNNER)
#include <stdio.h>
int main(int argc, char **argv) {
    uint8_t dummy[64];
    memset(dummy, 'A', sizeof(dummy));
    for (int i = 0; i < 20; i++) {
        dummy[0] = (uint8_t)i;
        LLVMFuzzerTestOneInput(dummy, sizeof(dummy));
    }
    printf("Done 20 runs in 0 second(s)\n");
    return 0;
}
#endif
