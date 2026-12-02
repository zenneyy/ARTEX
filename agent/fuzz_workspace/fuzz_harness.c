#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>



#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 4) {
        return 0;
    }

    (Data, Size);

    return 0;
}

#ifdef __cplusplus
}
#endif
