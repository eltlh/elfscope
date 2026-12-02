#include <stdio.h>

static volatile int result;

int main(int argc, char **argv) {
    char buffer[16];
    const char *input = argc > 1 ? argv[1] : "elfscope";
    result = snprintf(buffer, sizeof(buffer), "%s", input);
    return result < 0;
}
