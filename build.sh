#!/bin/sh
# 七个靶程序统一在这里编，省得每次敲一长串参数
# 基准选项：-m32 -fno-stack-protector -no-pie
# ret2shellcode/ret2reg 加 -z execstack，ret2syscall 用 -static
set -e
cd "$(dirname "$0")"

CC=${CC:-gcc}
BASE="-m32 -fno-stack-protector -no-pie -mpreferred-stack-boundary=2"

build() {
	name=$1
	shift
	echo "----- $name -----"
	$CC $BASE "$@" -o "bin/$name" "src/$name.c"
}

mkdir -p bin

build ret2text
build ret2shellcode -z execstack
# 课本里 buf2 在 rwx 段，这边编出来只有栈可执行，所以链接完手动改一下段权限
python3 tools/execdata.py bin/ret2shellcode
build ret2syscall -static
build ret2libc1
build ret2libc2
build ret2libc3
build ret2reg -z execstack

echo
echo "== done =="
ls -l bin/
