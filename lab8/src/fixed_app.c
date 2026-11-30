#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void process_username(const char *input) {
    char buffer[16];
    snprintf(buffer, sizeof(buffer), "%s", input);
    printf("User processed safely: %s\n", buffer);
}

void log_message(const char *msg) {
    printf("%s\n", msg);
}

void dynamic_memory_demo() {
    char *ptr = (char *)malloc(32);
    if (!ptr) return;
    snprintf(ptr, 32, "SessionToken_12345");
    printf("Before free: %s\n", ptr);
    free(ptr);
    ptr = NULL;

    char *temp = (char *)malloc(64);
    if (temp) {
        snprintf(temp, 64, "Temporary buffer");
        free(temp);
        temp = NULL;
    }
}

int main(int argc, char *argv[]) {
    const char *user = (argc > 1) ? argv[1] : "VeryLongUsernameThatOverflowsBuffer123";
    const char *msg  = (argc > 2) ? argv[2] : "Audit log entry %s %x";

    process_username(user);
    log_message(msg);
    dynamic_memory_demo();
    return 0;
}
