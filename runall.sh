#!/bin/sh
# 依次跑 7 份 exploit：记录退出码与成功标记，最后给出汇总。
# 任何一题失败都会让脚本以非 0 退出，避免"看起来跑完了"。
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
	printf '%-22s %-4s exit=%d marker=%-18s log=logs/%s.log\n' \
		"$name" "$status" "$rc" "$marker" "$name" | tee -a "$summary"
done

echo
if [ $fail -eq 0 ]; then
	echo "SUMMARY: 7/7 PASS" | tee -a "$summary"
else
	echo "SUMMARY: $fail FAILED" | tee -a "$summary"
fi
exit $fail