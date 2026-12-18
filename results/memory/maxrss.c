#include <fcntl.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    struct rusage ru; int st; pid_t p;
    if (argc < 2) return 2;
    p = fork();
    if (p == 0) { int n = open("/dev/null", O_WRONLY); dup2(n, 1); dup2(n, 2); execv(argv[1], argv + 1); _exit(127); }
    if (wait4(p, &st, 0, &ru) < 0) return 2;
    printf("%ld %d\n", ru.ru_maxrss, WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
    return 0;
}
