package io.github.mthli.appine

import android.os.Build
import android.system.Os
import android.system.OsConstants
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import kotlin.concurrent.thread

/**
 * Verifies the ARM64 Native Execution Backend on a real Android device with
 * `jniLibs.useLegacyPackaging = false`, launching `libappine_native_guest.so` directly from the
 * uncompressed 16 KiB-aligned APK entry via `/system/bin/linker64 <apk>!/lib/arm64-v8a/...`.
 */
@RunWith(AndroidJUnit4::class)
class NativeExecTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun readAll(machine: Long, console: Int): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (true) {
            val n = Native.read(machine, console, buf)
            if (n <= 0) break
            out.write(buf, 0, n)
        }
        return out.toString("UTF-8").replace("\r\n", "\n")
    }

    private fun checkedExec(
        machine: Long,
        program: String,
        argv: Array<String>,
        envp: Array<String> = ConsolePty.ENVIRONMENT,
        label: String,
    ): String {
        val console = Native.openConsole(machine, 24, 120)
        val output: String
        val status: Int
        try {
            val pid = Native.spawn(machine, console, program, argv, envp)
            output = readAll(machine, console)
            status = Native.waitFor(machine, pid)
        } finally {
            Native.closeConsole(machine, console)
        }
        assertEquals("$label\n$output", 0, status)
        return output
    }

    private fun checkedShell(machine: Long, script: String): String =
        checkedExec(machine, "/bin/sh", arrayOf("sh", "-c", script), label = script)

    private fun runExec(
        machine: Long,
        program: String,
        argv: Array<String>,
        envp: Array<String> = ConsolePty.ENVIRONMENT,
    ): Pair<String, Int> {
        val console = Native.openConsole(machine, 24, 120)
        try {
            val pid = Native.spawn(machine, console, program, argv, envp)
            val output = readAll(machine, console)
            val status = Native.waitFor(machine, pid)
            return output to status
        } finally {
            Native.closeConsole(machine, console)
        }
    }

    private fun withTempAlpineStore(name: String, block: (File) -> Unit) {
        val store = File(context.cacheDir, name)
        store.deleteRecursively()
        try {
            Rootfs.prepare(context, Rootfs.Distro.ALPINE, store = store)
            block(store)
        } finally {
            store.deleteRecursively()
        }
    }

    private fun depth(n: Int): Int = if (n < 0) 0 else depth(n + 1) + 1

    @Test
    fun nativeGuestLaunchesInPlaceFromUncompressedApkViaLinker64() {
        val extracted = File(context.applicationInfo.nativeLibraryDir)
            .listFiles()
            .orEmpty()
            .filter { it.name.endsWith(".so") }
        assertTrue(
            "expected no extracted .so files with useLegacyPackaging=false, found: $extracted",
            extracted.isEmpty(),
        )

        val store = File(context.cacheDir, "native-exec-test")
        store.deleteRecursively()
        try {
            Rootfs.prepare(context, Rootfs.Distro.ALPINE, store = store)
            val machine = Native.start(store.path, 3, false)
            try {
                // 0. Direct Machine::spawn (no execve wrapper) enters native mode on Tier 3
                val directMaps = checkedExec(
                    machine,
                    "/bin/busybox",
                    arrayOf("busybox", "cat", "/proc/self/maps"),
                    ConsolePty.ENVIRONMENT + "APPINE_NATIVE_EXEC=1",
                    "direct Machine::spawn failed:",
                )
                assertTrue(
                    "expected native 16 GiB ET_DYN base from Machine::spawn:\n$directMaps",
                    directMaps.contains(NATIVE_ET_DYN_BASE_PREFIX),
                )

                // 1. Explicit APPINE_NATIVE_EXEC=1 (Fast-SVC enabled by default)
                val fastMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox cat /proc/self/maps",
                )
                assertTrue("expected native 16 GiB ET_DYN base:\n$fastMaps", fastMaps.contains(NATIVE_ET_DYN_BASE_PREFIX))
                assertTrue("expected guest exe label:\n$fastMaps", fastMaps.contains("/bin/busybox"))
                assertTrue("expected [stack] label:\n$fastMaps", fastMaps.contains("[stack]"))
                assertFalse("leaked helper name:\n$fastMaps", fastMaps.contains("libappine_native_guest.so"))
                assertFalse("leaked linker64:\n$fastMaps", fastMaps.contains("linker64"))
                assertFalse("leaked base.apk:\n$fastMaps", fastMaps.contains("base.apk"))
                assertFalse("leaked sigreturn stub:\n$fastMaps", fastMaps.contains("3ff8000000-"))

                // 2. Explicit APPINE_NATIVE_FAST_SVC=0 (seccomp SIGSYS path)
                val sigsysMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 APPINE_NATIVE_FAST_SVC=0 /bin/busybox cat /proc/self/maps",
                )
                assertTrue("expected native 16 GiB ET_DYN base under SIGSYS:\n$sigsysMaps", sigsysMaps.contains(NATIVE_ET_DYN_BASE_PREFIX))

                // 3. Explicit APPINE_NATIVE_EXEC=0 escape hatch must stay in DBT
                val dbtMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=0 /bin/busybox cat /proc/self/maps",
                )
                assertFalse("expected DBT VA layout when disabled:\n$dbtMaps", dbtMaps.contains(NATIVE_ET_DYN_BASE_PREFIX))

                // 4. Default auto mode keeps lightweight busybox in DBT, runs non-lightweight binaries
                // natively, and supports native fork + wait + cached IDs cleanly.
                val autoBusyboxMaps = checkedShell(machine, "/bin/busybox cat /proc/self/maps")
                assertFalse("expected busybox in DBT under auto:\n$autoBusyboxMaps", autoBusyboxMaps.contains(NATIVE_ET_DYN_BASE_PREFIX))

                val autoNativeMaps = checkedShell(
                    machine,
                    "cp /bin/busybox /tmp/tac && chmod +x /tmp/tac && /tmp/tac /proc/self/maps",
                )
                assertTrue("expected /tmp/tac to run natively under auto:\n$autoNativeMaps", autoNativeMaps.contains(NATIVE_ET_DYN_BASE_PREFIX))
                assertTrue("expected /tmp/tac label:\n$autoNativeMaps", autoNativeMaps.contains("/tmp/tac"))

                val forkOut = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox sh -c 'pid=\$\$; sub=\$(/bin/busybox sh -c \"echo \\\$\\\$:\\\$PPID:\\\$(/bin/busybox head -n 1 /proc/self/maps)\"); echo FORK_OK:\$pid:\$sub'",
                )
                val forkLine = forkOut.lines().firstOrNull { it.startsWith("FORK_OK:") }
                assertTrue("expected native fork+wait+ppid output:\n$forkOut", forkLine != null)
                val forkParts = forkLine!!.split(':', limit = 5)
                assertEquals("expected FORK_OK:<pid>:<childPid>:<ppid>:<maps>:\n$forkOut", 5, forkParts.size)
                val parentPid = forkParts[1].toIntOrNull()
                val childPid = forkParts[2].toIntOrNull()
                val childPpid = forkParts[3].toIntOrNull()
                val childMap = forkParts[4]
                assertTrue("expected positive parent pid in $forkLine", parentPid != null && parentPid > 0)
                assertTrue("expected positive child pid in $forkLine", childPid != null && childPid > 0)
                assertTrue("expected positive child PPID in $forkLine", childPpid != null && childPpid > 0)
                assertEquals("expected child PPID to match parent pid in $forkLine", parentPid, childPpid)
                assertTrue("expected distinct child pid in $forkLine", childPid != parentPid)
                assertTrue("expected forked child native 16 GiB base in $forkLine", childMap.contains(NATIVE_ET_DYN_BASE_PREFIX))

                // 5. Verify AT_PAGESZ exposed to native guest matches the host kernel page size
                //    (4 KiB on 4K devices, 16 KiB on 16K devices) while DBT keeps 4 KiB, and
                //    exercise heap/mmap-heavy CLI commands natively (awk).
                val hostPageSize = Os.sysconf(OsConstants._SC_PAGESIZE)
                val expectedAuxvHex = String.format(Locale.ROOT, "%016x %016x", 6L, hostPageSize)
                val nativeAuxv = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox od -tx8 -An -w16 /proc/self/auxv",
                )
                assertTrue(
                    "expected AT_PAGESZ=$hostPageSize ($expectedAuxvHex) in native auxv:\n$nativeAuxv",
                    nativeAuxv.contains(expectedAuxvHex),
                )
                val dbtAuxv = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=0 /bin/busybox od -tx8 -An -w16 /proc/self/auxv",
                )
                assertTrue(
                    "expected AT_PAGESZ=4096 in DBT auxv:\n$dbtAuxv",
                    dbtAuxv.contains("0000000000000006 0000000000001000"),
                )

                val cliOut = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox awk 'BEGIN{s=0; for(i=1;i<=20000;i++){a[i]=i*3; s+=a[i]} print s}'",
                )
                assertEquals("awk heap/mmap stress output", "600030000\n", cliOut)
            } finally {
                Native.stop(machine)
            }

            // 6. Tier 1 (DBT) must stay in pure DBT even if APPINE_NATIVE_EXEC=1 is set
            val tier1Machine = Native.start(store.path, 1, false)
            try {
                val tier1Forced = checkedShell(
                    tier1Machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox cat /proc/self/maps",
                )
                assertFalse("Tier 1 must not enter native execution:\n$tier1Forced", tier1Forced.contains(NATIVE_ET_DYN_BASE_PREFIX))
                val tier1Auto = checkedShell(tier1Machine, "/tmp/tac /proc/self/maps")
                assertFalse("Tier 1 must keep non-lightweight binary in DBT:\n$tier1Auto", tier1Auto.contains(NATIVE_ET_DYN_BASE_PREFIX))
            } finally {
                Native.stop(tier1Machine)
            }
        } finally {
            store.deleteRecursively()
        }
    }

    @Test(timeout = 60_000)
    fun nativePoolSaturationFallsBackCleanlyToDbtAndReclaimsSlots() {
        assumeTrue(Settings.isTier3Supported())
        withTempAlpineStore("native-exec-pool-test") { store ->
            val machine = Native.start(store.path, 3, false)
            try {
                // Direct fork+execve mode (APPINE_NATIVE_ZYGOTE=0) must work cleanly.
                val noZygoteMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 APPINE_NATIVE_ZYGOTE=0 /bin/busybox head -n 1 /proc/self/maps",
                )
                assertTrue(
                    "expected native 16 GiB base with APPINE_NATIVE_ZYGOTE=0:\n$noZygoteMaps",
                    noZygoteMaps.contains(NATIVE_ET_DYN_BASE_PREFIX),
                )

                // Saturate APPINE_NATIVE_MAX_PROCS=2 with 4 concurrent native helpers and verify
                // excess processes fall back to DBT without hanging or leaking slots.
                val satOut = checkedShell(
                    machine,
                    """
                    set -eu
                    rm -rf /tmp/slot-out /tmp/slot-go
                    mkdir -p /tmp/slot-out
                    for i in 1 2 3 4; do
                        APPINE_NATIVE_EXEC=1 APPINE_NATIVE_MAX_PROCS=2 /bin/busybox sh -c '
                            IFS= read -r first < /proc/self/maps
                            printf "%s\n" "${'$'}first" > /tmp/slot-out/m'"${'$'}i"'
                            touch /tmp/slot-out/r'"${'$'}i"'
                            while [ ! -f /tmp/slot-go ]; do sleep 0.02; done
                        ' &
                    done
                    t=0
                    while [ "${'$'}t" -lt 200 ]; do
                        cnt=$(ls /tmp/slot-out/r* 2>/dev/null | wc -l)
                        [ "${'$'}cnt" -ge 4 ] && break
                        sleep 0.02
                        t=$((t + 1))
                    done
                    touch /tmp/slot-go
                    wait
                    native_cnt=$(grep -l '^400000000-' /tmp/slot-out/m* 2>/dev/null | wc -l)
                    total_cnt=$(ls /tmp/slot-out/m* 2>/dev/null | wc -l)
                    echo "SAT:${'$'}native_cnt:${'$'}total_cnt"
                    """.trimIndent(),
                )
                val satLine = satOut.lines().firstOrNull { it.startsWith("SAT:") }
                assertTrue("missing SAT summary:\n$satOut", satLine != null)
                val parts = satLine!!.split(':')
                val nativeCount = parts[1].toInt()
                val totalCount = parts[2].toInt()
                assertEquals("expected all 4 concurrent workers to complete:\n$satOut", 4, totalCount)
                assertTrue(
                    "expected 1..2 native helpers under APPINE_NATIVE_MAX_PROCS=2, got $nativeCount:\n$satOut",
                    nativeCount in 1..2,
                )

                // After all 4 exit, slots must be fully reclaimed so fresh native runs succeed.
                val afterMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 APPINE_NATIVE_MAX_PROCS=2 /bin/busybox head -n 1 /proc/self/maps",
                )
                assertTrue(
                    "expected native slot reclaimed after saturation:\n$afterMaps",
                    afterMaps.contains(NATIVE_ET_DYN_BASE_PREFIX),
                )
                assertNull("unexpected BKL stall", Native.bklStall(machine))
                assertTrue("unexpected kernel kills", Native.takeKills(machine).isNullOrEmpty())
            } finally {
                Native.stop(machine)
            }
        }
    }

    @Test(timeout = 60_000)
    fun nativeFaultIsolationUnderArtLibsigchain() {
        assumeTrue(Settings.isTier3Supported())
        withTempAlpineStore("native-exec-fault-test") { store ->
            Native.writeFile(store.path, "/tmp/t3-null-segv", staticElf(T3_NULL_SEGV), 0x1ed, true)
            Native.writeFile(store.path, "/tmp/t3-udf-sigill", staticElf(T3_UDF_SIGILL), 0x1ed, true)
            val machine = Native.start(store.path, 3, false)
            try {
                val nativeEnv = ConsolePty.ENVIRONMENT + "APPINE_NATIVE_EXEC=1"
                val (_, segvCode) = runExec(machine, "/tmp/t3-null-segv", arrayOf("t3-null-segv"), nativeEnv)
                assertEquals("expected SIGSEGV from null deref", -SIGSEGV, segvCode)
                val (_, illCode) = runExec(machine, "/tmp/t3-udf-sigill", arrayOf("t3-udf-sigill"), nativeEnv)
                assertEquals("expected SIGILL from udf #0", -SIGILL, illCode)

                assertTrue("guest faults must not be reported as kernel kills", Native.takeKills(machine).isNullOrEmpty())
                assertNull("unexpected BKL stall after guest faults", Native.bklStall(machine))

                // ART libsigchain must remain intact: GC and StackOverflowError still work.
                Runtime.getRuntime().gc()
                assertTrue(runCatching { depth(0) }.exceptionOrNull() is StackOverflowError)

                // Subsequent native execution on the same machine continues working normally.
                val maps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox head -n 1 /proc/self/maps",
                )
                assertTrue("expected native execution after faults:\n$maps", maps.contains(NATIVE_ET_DYN_BASE_PREFIX))
            } finally {
                Native.stop(machine)
            }
        }
    }

    @Test(timeout = 60_000)
    fun nativeConcurrentForkAndTrimMemoryRecovery() {
        assumeTrue(Settings.isTier3Supported())
        withTempAlpineStore("native-exec-trim-test") { store ->
            val machine = Native.start(store.path, 3, false)
            try {
                checkedShell(
                    machine,
                    "rm -f /tmp/t3-wake /tmp/t3-wake.out && mkfifo /tmp/t3-wake",
                )
                val sleeperPid = Native.spawn(
                    machine,
                    -1,
                    "/bin/busybox",
                    arrayOf("busybox", "sh", "-c", "read line < /tmp/t3-wake && echo \"woke:\$line\" > /tmp/t3-wake.out"),
                    ConsolePty.ENVIRONMENT + "APPINE_NATIVE_EXEC=1",
                )
                assertTrue("failed to spawn sleeping native helper", sleeperPid > 0)

                var workerResult = "" to -1
                val forkLoop = thread {
                    workerResult = runExec(
                        machine,
                        "/bin/sh",
                        arrayOf(
                            "sh",
                            "-c",
                            "set -eu; for n in 1 2 3 4 5 6; do " +
                                "APPINE_NATIVE_EXEC=1 /bin/busybox awk 'BEGIN{s=0; for(i=1;i<=4000;i++) s+=i; print s}' >/dev/null & " +
                                "APPINE_NATIVE_EXEC=1 /bin/busybox head -n 1 /proc/self/maps | grep -q '^400000000-' & " +
                                "wait; done; echo FORK_TRIM_OK",
                        ),
                    )
                }
                repeat(5) {
                    Thread.sleep(60)
                    Native.trimMemory(machine)
                }
                forkLoop.join(30_000)
                assertEquals("concurrent native fork loop failed:\n${workerResult.first}", 0, workerResult.second)
                assertTrue("missing FORK_TRIM_OK:\n${workerResult.first}", workerResult.first.contains("FORK_TRIM_OK"))

                checkedShell(machine, "printf 'tier3-ok\\n' > /tmp/t3-wake")
                assertEquals(0, Native.waitFor(machine, sleeperPid))
                assertEquals("woke:tier3-ok\n", checkedShell(machine, "cat /tmp/t3-wake.out"))

                // Fresh native launch after trimMemory drops ExecMemfdCache must still run natively.
                Native.trimMemory(machine)
                val afterMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox head -n 1 /proc/self/maps",
                )
                assertTrue("expected native execution after trimMemory:\n$afterMaps", afterMaps.contains(NATIVE_ET_DYN_BASE_PREFIX))
                assertNull("unexpected BKL stall", Native.bklStall(machine))
                assertTrue("unexpected kernel kills", Native.takeKills(machine).isNullOrEmpty())
            } finally {
                Native.stop(machine)
            }
        }
    }

    private fun androidPhantomKillerDisabled(): Boolean {
        if (Build.VERSION.SDK_INT < 31) return true
        fun readProp(key: String): String {
            val p = ProcessBuilder("/system/bin/getprop", key).start()
            return try {
                p.inputStream.bufferedReader().use { it.readText() }.trim()
            } finally {
                p.waitFor()
            }
        }
        val sys = readProp("sys.fflag.override.settings_enable_monitor_phantom_procs")
        val effective = sys.ifEmpty {
            readProp("persist.sys.fflag.override.settings_enable_monitor_phantom_procs")
        }
        return effective.equals("false", ignoreCase = true)
    }

    @Test(timeout = 120_000)
    fun nativePhantomProcessBudgetUnderStockAndroidLimit() {
        assumeTrue(Settings.isTier3Supported())
        val unrestricted = androidPhantomKillerDisabled()
        withTempAlpineStore("native-exec-phantom-test") { store ->
            val machine = Native.start(store.path, 3, false)
            try {
                // Stress default Android native pool sizing with 24 concurrent guest processes
                // across 3 waves: stock Android 12+ caps at 16 (staying safely under
                // max_phantom_processes=32), while disabling child process restrictions lifts the
                // default cap to 2048 so all 24 workers run natively.
                val out = checkedShell(
                    machine,
                    """
                    set -eu
                    for wave in 1 2 3; do
                        rm -rf /tmp/pp-out /tmp/pp-go
                        mkdir -p /tmp/pp-out
                        pids=""
                        for i in $(seq 1 24); do
                            APPINE_NATIVE_EXEC=1 /bin/busybox sh -c '
                                IFS= read -r first < /proc/self/maps
                                printf "%s\n" "${'$'}first" > /tmp/pp-out/m'"${'$'}i"'
                                /bin/busybox awk "BEGIN{s=0; for(k=1;k<=3000;k++) s+=k; print s}" > /tmp/pp-out/a'"${'$'}i"'
                                touch /tmp/pp-out/r'"${'$'}i"'
                                while [ ! -f /tmp/pp-go ]; do sleep 0.02; done
                            ' &
                            pids="${'$'}pids ${'$'}!"
                        done
                        t=0
                        while [ "${'$'}t" -lt 400 ]; do
                            cnt=$(ls /tmp/pp-out/r* 2>/dev/null | wc -l)
                            [ "${'$'}cnt" -ge 24 ] && break
                            sleep 0.02
                            t=$((t + 1))
                        done
                        sleep 0.5
                        touch /tmp/pp-go
                        for p in ${'$'}pids; do
                            wait "${'$'}p"
                        done
                        native_cnt=$(grep -l '^400000000-' /tmp/pp-out/m* 2>/dev/null | wc -l)
                        total_cnt=$(ls /tmp/pp-out/r* 2>/dev/null | wc -l)
                        echo "WAVE:${'$'}wave:${'$'}native_cnt:${'$'}total_cnt"
                    done
                    """.trimIndent(),
                )
                val waves = out.lines().filter { it.startsWith("WAVE:") }
                assertEquals("expected 3 stress waves:\n$out", 3, waves.size)
                for (w in waves) {
                    val parts = w.split(':')
                    val nativeCount = parts[2].toInt()
                    val totalCount = parts[3].toInt()
                    assertEquals("expected all 24 workers alive and clean in $w:\n$out", 24, totalCount)
                    if (unrestricted) {
                        assertEquals(
                            "expected all 24 workers native when phantom killer is disabled in $w:\n$out",
                            24,
                            nativeCount,
                        )
                    } else {
                        assertTrue(
                            "expected 1..16 native helpers under default Android cap in $w, got $nativeCount:\n$out",
                            nativeCount in 1..16,
                        )
                    }
                }
                val afterMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox head -n 1 /proc/self/maps",
                )
                assertTrue("expected native slot available after waves:\n$afterMaps", afterMaps.contains(NATIVE_ET_DYN_BASE_PREFIX))
                assertNull("unexpected BKL stall", Native.bklStall(machine))
                assertTrue("unexpected kernel kills", Native.takeKills(machine).isNullOrEmpty())
            } finally {
                Native.stop(machine)
            }
        }
    }

    private companion object {
        const val NATIVE_ET_DYN_BASE_PREFIX = "400000000-"
        const val SIGILL = 4
        const val SIGSEGV = 11
        val SVC = 0xd4000001L.toInt()

        val T3_NULL_SEGV = intArrayOf(
            0xd2800000L.toInt(), // movz x0, #0
            0xf9400000L.toInt(), // ldr x0, [x0] -> SIGSEGV
            0xd2800bc8L.toInt(), // movz x8, #94 (__NR_exit_group)
            SVC,
        )

        val T3_UDF_SIGILL = intArrayOf(
            0x00000000,          // udf #0 -> SIGILL
            0xd2800bc8L.toInt(), // movz x8, #94 (__NR_exit_group)
            SVC,
        )

        fun staticElf(code: IntArray): ByteArray {
            val base = 0x400000L
            val headers = 64 + 56
            val size = (headers + 4 * code.size).toLong()
            val b = ByteBuffer.allocate(size.toInt()).order(ByteOrder.LITTLE_ENDIAN)
            b.put(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), 2, 1, 1, 0))
            b.put(ByteArray(8))
            b.putShort(2).putShort(183).putInt(1).putLong(base + headers).putLong(64).putLong(0).putInt(0)
            b.putShort(64).putShort(56).putShort(1).putShort(64).putShort(0).putShort(0)
            // 64 KiB alignment satisfies both 4 KiB and 16 KiB Android page sizes.
            b.putInt(1).putInt(5).putLong(0).putLong(base).putLong(base).putLong(size).putLong(size).putLong(0x10000)
            code.forEach { b.putInt(it) }
            return b.array()
        }
    }
}
