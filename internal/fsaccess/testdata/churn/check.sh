#!/bin/sh
set -eu
usage=$(df -Pk /)
awk 'END { print "Docker KiB free", $4; if ($4 < 8388608) exit 88 }' <<EOF
$usage
EOF
d=internal/fsaccess
m=internal/discover/mounts
for f in "$d"/*.go "$d"/testdata/churn/guest_test.go \
  "$m/table.go" "$m/mounts_test.go" "$m/process.go" "$m/process_test.go" \
  internal/discover/containers/turnover_test.go internal/readers/access_test.go internal/readers/registry.go; do
  unformatted=$(gofmt -l "$f")
  if test -n "$unformatted"; then
    echo "BEGIN_CHURN $f"
    gofmt "$f"
    echo END_CHURN
  fi
done
rc=0
mode_args=$#
set -- ./internal/discover/mounts ./internal/discover/containers ./internal/readers
if test "$mode_args" = 0; then set -- "$@" ./internal/fsaccess; fi
go vet "$@" || rc=$?
echo "VET exit=$rc"
go test -v -count=1 -skip '^TestMountOpenCost$' "$@" || rc=$?
go test -count=1 -run '^Test(TheProgramHasNoCodeForWhatItMustNotDo|CheckedRootBoundaries)$' ./internal/app || rc=$?
source_file=internal/discover/mounts/process.go
sed 's/return root.Type != "overlay" \&\& !strings.HasPrefix/return root.Type == "overlay" || !strings.HasPrefix/' "$source_file" > /tmp/host.go
printf '{"Replace":{"%s/%s":"/tmp/host.go"}}\n' "$PWD" "$source_file" > /tmp/host.json
code=0
go test -count=1 -overlay /tmp/host.json -run '^TestHostEvidence$' ./internal/discover/mounts > /tmp/host.log 2>&1 || code=$?
cat /tmp/host.log
echo "MUTATION TestHostEvidence exit=$code"
if test "$code" != 1 || ! grep -q 'FAIL: TestHostEvidence/pidhost' /tmp/host.log; then rc=1; fi
if test "$mode_args" != 0; then exit "$rc"; fi
echo "COST before"
(cd .cache/mount-churn/base/collector && go test -v -count=1 -run '^TestMountOpenCost$' ./internal/fsaccess) || rc=$?
echo "COST after"
go test -v -count=1 -run '^TestMountOpenCost$' ./internal/fsaccess || rc=$?
mutate() {
  sed "$1" "$d/mounts_linux.go" > /tmp/changed.go
  printf '{"Replace":{"%s/%s/mounts_linux.go":"/tmp/changed.go"}}\n' "$PWD" "$d" > /tmp/overlay.json
  code=0
  go test -count=1 -overlay /tmp/overlay.json -run "^$2$" "./$d" > /tmp/mutant.log 2>&1 || code=$?
  cat /tmp/mutant.log
  echo "MUTATION $2 exit=$code"
  if test "$code" != 1 || ! grep -q "^--- FAIL: $2" /tmp/mutant.log; then rc=1; fi
}
mutate 's/return changed(old, next) || changed(next, old)/return changed(old, next)/' TestChurnOvermount
mutate 's/if root == "" {/if false {/' TestOpaqueRootBeforePathAccess
mutate 's/if step >= count && bytes.Equal(raw, *next\[i\].raw) {/if step >= count {/' TestChurnBracket
exit "$rc"
