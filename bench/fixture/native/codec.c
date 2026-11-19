#include <string.h>
#include <stdlib.h>

void copy(char *src) {
    char buf[64];
    strcpy(buf, src);
    gets(buf);
}

void run(char *cmd) {
    system(cmd);
}
