# Run the rows of gvisor.filters for one difftest group.
set -eu
dir=$(dirname "$0")
group=$1
found=0
failed=0
while read -r name program expected only skip tmpdir; do
    [ "$name" = "$group" ] || continue
    found=1
    [ "$skip" != - ] || skip=""
    # Optional tier-specific skips: whitespace-separated `<program>=<count>:<gtest_filter>` entries.
    for entry in ${GTEST_TIER_SKIP:-}; do
        tprog=${entry%%=*}
        [ "$tprog" = "$program" ] || continue
        rest=${entry#*=}
        tcount=${rest%%:*}
        tfilter=${rest#*:}
        skip=${skip:+$skip:}$tfilter
        expected=$((expected - tcount))
    done
    echo "@ $program"
    (
        if [ -n "$tmpdir" ]; then export TEST_TMPDIR="$tmpdir"; fi
        GTEST_FAILURE_DETAILS=1 ONLY="$only" sh "$dir/run.sh" gvisor "$skip" "$program" </dev/null
    ) |
        awk -v program="$program" -v expected="$expected" '
            { print }
            /^  out: / { next }
            { results++ }
            NF == 2 && $2 == "ok" { passed++ }
            END {
                if (results != expected || passed != expected) {
                    printf "%s: expected %d passes, got %d in %d result lines\n", program, expected, passed, results
                    exit 1
                }
            }' || failed=1
done < "$dir/gvisor.filters"
if [ "$found" = 0 ]; then
    echo "unknown gVisor selection: $group" >&2
    exit 1
fi
exit "$failed"
