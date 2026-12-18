#ifndef INPUT_UTILS_H
#define INPUT_UTILS_H

#include <stddef.h>

/* Reads an integer from stdin using the given prompt.
 * On invalid input, prints a message and returns 1 (safe default). */
int read_int(const char *prompt);

/* Reads a whitespace-delimited string (max len-1 chars) from stdin
 * using the given prompt, and guarantees null termination in out. */
void safe_read_string(const char *prompt, char *out, size_t len);

#endif /* INPUT_UTILS_H */