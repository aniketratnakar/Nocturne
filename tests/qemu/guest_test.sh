#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Proprietary
# Runs inside the OP-TEE guest (BusyBox sh). Needs a device whose ledger has
# never been provisioned. Usage: guest_test.sh DIR
# DIR holds nocturne-ledger and the files written by `vectors.py gen`.
cd "$1" || exit 1
CLI=./nocturne-ledger
ORDER=
BUDGET=
. ./params
fails=0

# check NAME EXPECTED_EXIT EXPECTED_TEXT COMMAND...
check() {
	name=$1 want=$2 text=$3
	shift 3
	out=$("$@" 2>&1)
	got=$?
	if [ "$got" -eq "$want" ] && printf '%s\n' "$out" | grep -q -- "$text"; then
		echo "ok   $name"
	else
		echo "FAIL $name (exit $got, wanted $want with '$text'): $out"
		fails=$((fails + 1))
	fi
}

charge() { "$CLI" charge "$1" "$2" update.sha256 "$3"; }

DENIED=0xffff0001
SECURITY=0xffff000f

check "status refused before provisioning" 1 "status failed" $CLI status
check "provision" 0 "" $CLI provision server_pub.bin "$ORDER" "$BUDGET" device_pub.bin
check "second provision refused" 1 $DENIED $CLI provision server_pub.bin "$ORDER" "$BUDGET" ignored.bin
check "tampered config refused" 1 $SECURITY charge tampered.cfg r1.sig ignored.bin
check "config signed by another key refused" 1 $SECURITY charge r1.cfg stranger.sig ignored.bin
check "refusals left the ledger unchanged" 0 "spent=0.000000  last_seq=0" $CLI status
check "round 1 accepted" 0 "" charge r1.cfg r1.sig r1.receipt
check "round 1 replay refused" 1 $DENIED charge r1.cfg r1.sig ignored.bin
check "round 3 accepted" 0 "" charge r3.cfg r3.sig r3.receipt
check "older round 2 refused" 1 $DENIED charge r2.cfg r2.sig ignored.bin
check "over-budget round 4 refused" 3 "budget exhausted" charge r4_over.cfg r4_over.sig ignored.bin
check "ledger unchanged after refusal" 0 "spent=0.008000  last_seq=3" $CLI status
check "round 5 uses the exact remainder" 0 "" charge r5_exact.cfg r5_exact.sig r5_exact.receipt
check "final state" 0 "spent=0.012000  last_seq=5" $CLI status

sync
if [ "$fails" -eq 0 ]; then
	echo "NOCTURNE-RESULT: PASS"
else
	echo "NOCTURNE-RESULT: FAIL ($fails)"
fi
[ "$fails" -eq 0 ]
