#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void process_username(const char *input) {
    char buffer[16];
    strcpy(buffer, input);
    printf("User processed: %s\n", buffer);
}

void log_message(const char *msg) {
    printf(msg);
    printf("\n");
}

void dynamic_memory_demo() {
    char *ptr = (char *)malloc(32);
    if (!ptr) return;
    strcpy(ptr, "SessionToken_12345");
    free(ptr);
    printf("After free: %s\n", ptr);

    char *leak = (char *)malloc(64);
    strcpy(leak, "Leaked sensitive buffer");
}

int main(int argc, char *argv[]) {
    const char *user = (argc > 1) ? argv[1] : "VeryLongUsernameThatOverflowsBuffer123";
    const char *msg  = (argc > 2) ? argv[2] : "Audit log entry %s %x";

    process_username(user);
    log_message(msg);
    dynamic_memory_demo();
    return 0;
}
