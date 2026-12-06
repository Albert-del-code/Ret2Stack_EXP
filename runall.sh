#!/bin/sh
# 七份 exploit 一次跑完，把输出留在 logs/ 里方便回头翻
cd "$(dirname "$0")"
PY=${PY:-/home/badguy/pwn-env/bin/python}
mkdir -p logs
summary=logs/summary.txt
: > "$summary"
fail=0

for f in exp/exp*.py; do
	name=$(basename "$f" .py)
	marker=$(echo "${name#exp?_}" | tr 'a-z' 'A-Z')_OK
	$PY "$f" > "logs/$name.log" 2>&1
	rc=$?
	if [ $rc -eq 0 ] && grep -q "$marker" "logs/$name.log"; then
		status=PASS
	else
		status=FAIL
		fail=$((fail + 1))
	fi
	printf '%-22s %-4s exit=%d\n' "$name" "$status" "$rc" | tee -a "$summary"
done

echo
if [ $fail -eq 0 ]; then
	echo "7/7 PASS" | tee -a "$summary"
else
	echo "$fail FAILED" | tee -a "$summary"
fi
exit $fail
