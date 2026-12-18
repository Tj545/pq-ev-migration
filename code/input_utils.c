#include <stdio.h>
#include "input_utils.h"

int read_int(const char *prompt)
{
    int value;

    printf("%s", prompt);

    if (scanf("%d", &value) != 1)
    {
        printf("Invalid input. Defaulting to 1.\n");
        return 1;
    }

    return value;
}

void safe_read_string(const char *prompt, char *out, size_t len)
{
    printf("%s", prompt);

    if (scanf("%49s", out) != 1)
    {
        printf("Input error.\n");
        out[0] = '\0';
        return;
    }

    /* ensure null termination */
    out[len - 1] = '\0';
}