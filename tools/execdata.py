#!/usr/bin/env python3
"""让数据段带上执行权限。

课件里 ret2shellcode 的前提是“存在一块权限为 rwx 的内存区域”，
shellcode 由 strncpy() 抄进全局 buf2 后直接跳过去执行。

但现代 binutils 的 -z execstack 只把 PT_GNU_STACK 标成 RWE，
新版内核也不再对这类程序启用 READ_IMPLIES_EXEC，
于是 buf2 所在的 PT_LOAD 仍然是 RW，跳过去就是 SIGSEGV。

这里把最后一个 RW 的 PT_LOAD 的 p_flags 从 6 改成 7（RWX），
等价于课件环境里那块可执行的数据区。改动只有 4 个字节，
readelf -lW 可以直接看到前后差别。
"""
import struct
import sys

PT_LOAD = 1
PF_W = 0x2
PF_R = 0x4
PF_X = 0x1


def mark_exec_data(path):
    with open(path, "rb") as fp:
        data = bytearray(fp.read())

    e_phoff = struct.unpack_from("<I", data, 0x1C)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x2A)[0]
    e_phnum = struct.unpack_from("<H", data, 0x2C)[0]

    target = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if struct.unpack_from("<I", data, off)[0] != PT_LOAD:
            continue
        flags = struct.unpack_from("<I", data, off + 24)[0]
        if flags == (PF_R | PF_W):
            target = off + 24

    if target is None:
        print("%s: no RW PT_LOAD, nothing to do" % path)
        return 1

    struct.pack_into("<I", data, target, PF_R | PF_W | PF_X)
    with open(path, "wb") as fp:
        fp.write(data)
    print("%s: data segment -> RWE" % path)
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: execdata.py <binary>")
        sys.exit(2)
    sys.exit(mark_exec_data(sys.argv[1]))
