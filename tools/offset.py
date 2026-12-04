#!/usr/bin/env python3
"""量出每个靶程序的返回地址偏移（课件做法：在 call gets 处看 eax 与 ebp）。

课件第 21～23 页：在 call _gets 处下断点，此时 eax 已经存放了缓冲区 s 的地址，
用 ebp - eax 得到 s 到栈底的字节数；再 +4 跳过保存的 ebp，
就是“覆盖到 main() 返回地址”所需的填充长度。
"""
import os
import re
import subprocess
import sys

BINS = [
    "ret2text",
    "ret2shellcode",
    "ret2syscall",
    "ret2libc1",
    "ret2libc2",
    "ret2libc3",
    "ret2reg",
]

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def gets_call_site(path):
    """在 main 的反汇编里找 call gets 的地址。"""
    out = subprocess.run(
        ["objdump", "-d", "--disassemble=main", path],
        capture_output=True,
    ).stdout.decode("utf-8", "replace")

    for line in out.splitlines():
        if "\tcall" not in line:
            continue
        if "gets" not in line:
            continue
        m = re.match(r"\s*([0-9a-f]+):", line)
        if m:
            return int(m.group(1), 16), line.strip()
    return None, None


def measure(path):
    addr, insn = gets_call_site(path)
    if addr is None:
        return None, None, None, "no call gets in main"

    script = [
        "set confirm off",
        "set pagination off",
        "break *%#x" % addr,
        "run < /dev/null",
        'printf "EAX=%#x\\n", $eax',
        'printf "EBP=%#x\\n", $ebp',
        "kill",
        "quit",
    ]
    cmd = ["gdb", "-q", "-batch"]
    for line in script:
        cmd += ["-ex", line]
    cmd.append(path)

    out = subprocess.run(cmd, capture_output=True).stdout.decode("utf-8", "replace")
    eax = re.search(r"EAX=(0x[0-9a-f]+)", out)
    ebp = re.search(r"EBP=(0x[0-9a-f]+)", out)
    if not eax or not ebp:
        return None, None, None, out[-500:]
    s = int(eax.group(1), 16)
    base = int(ebp.group(1), 16)
    return base - s + 4, s, base, insn


def main():
    failed = 0
    print("%-14s %6s  %-10s %-10s  %s" % ("binary", "offset", "ebp", "s", "call site"))
    for name in BINS:
        path = os.path.join(ROOT, "bin", name)
        if not os.path.exists(path):
            print("%-14s  missing" % name)
            failed += 1
            continue
        off, s, ebp, note = measure(path)
        if off is None:
            print("%-14s  failed: %s" % (name, note))
            failed += 1
            continue
        print("%-14s %6d  %#-10x %#-10x  %s" % (name, off, ebp, s, note))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
