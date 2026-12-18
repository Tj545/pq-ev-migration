#!/usr/bin/env bash
# Entry 050 (R6-9): memory per configuration, one handshake each (Thejas Rao, NITK).
#   ./experiments/run_memory.sh <build-dir> <out-dir>
# Per role: peak RSS of the process (wait4 rusage, KB, includes shared libraries)
# and valgrind massif peak of heap + stack (bytes, the program's own memory).
# Run with nothing else on loopback and no netem on lo.
set -u
B=$(realpath "$1"); OUT=$(realpath -m "$2"); CODE=$(realpath "$(dirname "$0")/../code")
tc qdisc show dev lo | grep -q netem && { echo "[!] netem is active on lo; remove it first"; exit 1; }
rm -rf "$OUT"; mkdir -p "$OUT"
"$B/pqc_keygen" --id "$OUT/id" --trust "$OUT/trust" > "$OUT/keygen.log"
{ date -Iseconds; uname -a; git -C "$(dirname "$0")/.." log --oneline -1; valgrind --version; } > "$OUT/environment.txt"

# peak RSS via wait4(): a small C wrapper, so the measured child is not a copy of a
# large interpreter before exec (Linux keeps ru_maxrss across exec)
cat > "$OUT/maxrss.c" <<'C'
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
C
gcc -O2 -o "$OUT/maxrss" "$OUT/maxrss.c" || { echo "[!] gcc failed"; exit 1; }
PEAK='import re,sys
t = open(sys.argv[1]).read()
v = [int(a) + int(b) + int(c) for a, b, c in re.findall(r"mem_heap_B=(\d+)\nmem_heap_extra_B=(\d+)\nmem_stacks_B=(\d+)", t)]
print(max(v) if v else "none")'

printf "config\trole\tpeak_rss_KB\texit_native\tmassif_peak_heap_stack_B\texit_valgrind\n" > "$OUT/memory.tsv"
i=0
for c in L1:pqc_l1.json:1 L3:pqc_l3.json:3 L5:pqc_l5.json:5 HYB:hybrid_l3.json:3 CLS:classical.json:0 HYBS:hybsig_l3.json:3; do
  name=${c%%:*}; rest=${c#*:}; pol=${rest%%:*}; lvl=${rest##*:}
  offer=full; [ "$name" = HYBS ] && offer=all          # as in run_net.sh
  port=$((9570 + i)); i=$((i + 1))
  SRV=("$B/server" --port "$port" --policy "$CODE/policies/$pol" --id "$OUT/id" --caps all --once --quiet --timeout 30)
  CLI=("$B/client" --host 127.0.0.1 --port "$port" --trust "$OUT/trust" --offer "$offer" --min-level "$lvl" --quiet --timeout 60)

  # 1) peak RSS, native run
  "$OUT/maxrss" "${SRV[@]}" > "$OUT/rss_server_$name.txt" & sp=$!; sleep 0.5
  "$OUT/maxrss" "${CLI[@]}" > "$OUT/rss_client_$name.txt"; wait "$sp"

  # 2) heap + stack under valgrind massif (%p: one file per process, so a fork shows up)
  valgrind --tool=massif --stacks=yes --massif-out-file="$OUT/massif_server_$name.%p" "${SRV[@]}" \
    > /dev/null 2> "$OUT/vg_server_$name.log" & sp=$!; sleep 4
  valgrind --tool=massif --stacks=yes --massif-out-file="$OUT/massif_client_$name.%p" "${CLI[@]}" \
    > /dev/null 2> "$OUT/vg_client_$name.log"; vc=$?
  wait "$sp"; vs=$?

  for role in server client; do
    read -r kb ex < "$OUT/rss_${role}_$name.txt"
    pk=$(for f in "$OUT"/massif_${role}_"$name".*; do [ -f "$f" ] && python3 -c "$PEAK" "$f"; done | tr '\n' ' ')
    [ "$role" = server ] && vx=$vs || vx=$vc
    printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$name" "$role" "$kb" "$ex" "${pk% }" "$vx" >> "$OUT/memory.tsv"
  done
  echo "[*] $name done"
done
echo; column -t -s $'\t' "$OUT/memory.tsv" 2>/dev/null || cat "$OUT/memory.tsv"
