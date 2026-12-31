# difftest-files: gtest
# docker-run-options: --security-opt apparmor=unconfined
if [ "${APPINE_TIER:-}" = 3 ]; then
    # kernel/native: Tier 3 guest VA is bounded below 256 GiB, so MAP_FIXED at 0x300000000000 is rejected
    export GTEST_TIER_SKIP="mmap_test=1:MMapTest.MapFixed64"
fi
sh /tmp/difftest-files/gtest/selected.sh syscalls
