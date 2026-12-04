#!/bin/sh
# 汇总七个靶程序的保护配置（checksec）与关键段的权限（readelf -lW）
cd "$(dirname "$0")/.." || exit 1
export PATH=/home/badguy/pwn-env/bin:$PATH

printf '%-15s %-14s %-19s %-28s %-20s %s\n' prog RELRO Canary NX PIE stack
for f in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 ret2reg; do
  o=$(checksec --file=bin/$f 2>&1)
  r=$(echo "$o" | sed -n 's/^ *RELRO: *//p')
  c=$(echo "$o" | sed -n 's/^ *Stack: *\(No canary found\|Canary found\)/\1/p')
  n=$(echo "$o" | sed -n 's/^ *NX: *//p')
  p=$(echo "$o" | sed -n 's/^ *PIE: *//p')
  s=$(echo "$o" | sed -n 's/^ *Stack: *Executable/Executable/p')
  if [ -z "$s" ]; then s=RW; fi
  printf '%-15s %-14s %-19s %-28s %-20s %s\n' "$f" "$r" "$c" "$n" "$p" "$s"
done
echo
echo '$ readelf -lW bin/ret2shellcode | grep -E "LOAD|GNU_STACK"'
readelf -lW bin/ret2shellcode | grep -E 'LOAD|GNU_STACK'