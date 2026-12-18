package io.github.mthli.appine

import android.os.Environment
import android.os.StatFs
import android.os.SystemClock
import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * One kernel's authenticated loopback storage endpoint (the android/documents map): the
 * guest FUSE daemon (`appine-sdcardd`, mounting `/sdcard`) and the `appine-setup-storage`
 * command connect here, and [StorageFiles] performs their file operations directly under
 * Android shared storage. Like [BrowserBridge], initial-namespace guest AF_INET sockets
 * reach this host socket and the port plus a random UUID token are written to
 * [CONFIG_PATH] in the guest, so any guest program can read the token — the same exposure
 * as the browser endpoint, accepted because the guest is the user's own system.
 *
 * Wire protocol, shared with the daemon: a frame is a big-endian u32 payload length plus
 * the payload, at most [MAX_FRAME] bytes. A request is a u8 op plus fields; a response is
 * a big-endian i32 errno (0 on success) plus fields, which are present only on success.
 * Strings are a u16 length plus UTF-8 bytes; paths are relative to the storage root with
 * `""` naming the root. The first frame must authenticate (op 1) or the connection closes
 * after an `EACCES` reply. The daemon holds one long-lived connection; setup commands use
 * short ones, so each connection gets its own thread and its own [StorageFiles] (and thus
 * its own open handles, closed when it disconnects).
 *
 * Every file operation is gated: while privacy mode locks the app, or all-files access is
 * not granted, operations fail with `EACCES`. Setup and status requests are not gated —
 * they report that state instead. Refusals and other non-zero errnos are logged (op, path,
 * errno, source; never contents) so a broken mount is diagnosable from logcat.
 */
internal class StorageBridge(
    private val permissionGranted: () -> Boolean,
    private val privacyLocked: () -> Boolean,
    private val setup: (openIntent: Boolean) -> Int,
    private val status: () -> Int,
) : Closeable {
    private val closed = AtomicBoolean()
    private val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
    private val token = UUID.randomUUID().toString()
    val configuration = "${server.localPort}\n$token\n"
    private val root = Environment.getExternalStorageDirectory()
    private val clients = mutableSetOf<Socket>()

    /** Diagnostic log budget: the first refusals in full, then a sampled trickle. */
    private val loggedErrors = AtomicInteger()

    /** The most recent refusal, for the in-terminal diagnostic report ([OP_DIAG]). */
    @Volatile private var lastError: String? = null

    init {
        thread(name = "appine-storage", isDaemon = true) {
            while (!closed.get()) {
                try {
                    val socket = server.accept()
                    synchronized(clients) { clients += socket }
                    // close() may have snapshotted the clients before this accept landed.
                    if (closed.get()) runCatching { socket.close() }
                    thread(name = "appine-storage-conn", isDaemon = true) {
                        try {
                            serve(socket)
                        } catch (_: IOException) {
                            // A client may leave mid-frame; close also interrupts I/O.
                        } finally {
                            synchronized(clients) { clients -= socket }
                            runCatching { socket.close() }
                        }
                    }
                } catch (_: IOException) {
                    // Accept fails when close() shuts the server socket; the loop then ends.
                    if (closed.get()) break
                }
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { server.close() }
        val copy = synchronized(clients) { clients.toList() }
        for (socket in copy) runCatching { socket.close() }
    }

    /**
     * Logs a refused/failed operation with its source, sampled so a guest walking a
     * broken mount cannot flood logcat. Paths only, never file contents.
     */
    private fun logError(op: Int, path: String?, errno: Int, source: String) {
        lastError = "op=$op path=${path ?: "-"} errno=$errno source=$source"
        val count = loggedErrors.incrementAndGet()
        if (count <= 50 || count % 100 == 0) {
            Log.w(TAG, "storage op=$op path=${path ?: "-"} errno=$errno source=$source")
        }
    }

    /**
     * A grant given while the app process was already running does not take
     * effect for direct file access until the process restarts (Android sets
     * up the storage mount namespace at process start), even though
     * [permissionGranted] already reports true. Report that state distinctly
     * so setup can tell the user to reopen Appine instead of mounting a
     * filesystem whose every operation fails with `EACCES`.
     */
    private fun effectiveStatus(status: Int): Int =
        if (status == STATUS_GRANTED && !storageUsable()) STATUS_RESTART_REQUIRED else status

    private fun serve(socket: Socket) {
        val input = socket.getInputStream()
        val output = socket.getOutputStream()
        val files = StorageFiles(root)
        try {
            var authenticated = false
            while (!closed.get()) {
                val payload = readFrame(input) ?: return
                if (!authenticated) {
                    if (!authenticate(payload)) {
                        writeFrame(output, Writer().i32(StorageFiles.EACCES).bytes())
                        return
                    }
                    authenticated = true
                    writeFrame(output, Writer().i32(0).bytes())
                    continue
                }
                val response = try {
                    dispatch(files, payload)
                } catch (_: Malformed) {
                    // A frame that does not parse cannot be resynchronized; say so and hang up.
                    writeFrame(output, Writer().i32(StorageFiles.EINVAL).bytes())
                    return
                } catch (_: Exception) {
                    Writer().i32(StorageFiles.EIO).bytes()
                }
                writeFrame(output, response)
            }
        } finally {
            files.closeAll()
        }
    }

    private fun authenticate(payload: ByteArray): Boolean {
        val reader = Reader(payload)
        return try {
            if (reader.u8() != OP_AUTH) return false
            val given = reader.string()
            reader.requireEnd()
            MessageDigest.isEqual(given.toByteArray(Charsets.UTF_8), token.toByteArray(Charsets.UTF_8))
        } catch (_: Malformed) {
            false
        }
    }

    /** Handles one authenticated request payload and returns the response payload. */
    private fun dispatch(files: StorageFiles, payload: ByteArray): ByteArray {
        val reader = Reader(payload)
        val op = reader.u8()
        // Setup and status report the gate state, so they are not gated themselves.
        if (op == OP_SETUP) {
            val openIntent = reader.u8() != 0
            reader.requireEnd()
            return Writer().i32(0).u8(effectiveStatus(setup(openIntent))).bytes()
        }
        if (op == OP_STATUS) {
            reader.requireEnd()
            return Writer().i32(0).u8(effectiveStatus(status())).bytes()
        }
        if (op == OP_DIAG) {
            reader.requireEnd()
            return Writer().i32(0).string(diagnosticReport(files)).bytes()
        }
        if (op == OP_AUTH) return Writer().i32(StorageFiles.EINVAL).bytes()
        // No grant cache: a cached false from before the user granted access would
        // refuse every operation on a mount the supervisor started precisely because
        // the grant (and the usability probe) had just turned true.
        val locked = privacyLocked()
        val granted = permissionGranted()
        if (locked || !granted) {
            logError(op, reader.peekString(), StorageFiles.EACCES,
                "gate privacyLocked=$locked granted=$granted")
            return Writer().i32(StorageFiles.EACCES).bytes()
        }
        val logPath = reader.peekString()
        files.errorSource = null
        val writer = Writer()
        when (op) {
            OP_STAT -> {
                val outcome = files.stat(reader.string().also { reader.requireEnd() })
                writer.i32(outcome.errno)
                outcome.value?.let { writer.attr(it) }
            }
            OP_LIST -> {
                val outcome = files.list(reader.string().also { reader.requireEnd() })
                writer.i32(outcome.errno)
                outcome.value?.let { entries -> writer.entries(entries) }
            }
            OP_OPEN -> {
                val path = reader.string()
                val flags = reader.u32()
                val mode = reader.u32()
                reader.requireEnd()
                val outcome = files.open(path, flags, mode)
                writer.i32(outcome.errno)
                outcome.value?.let { writer.u32(it.handle).attr(it.attr) }
            }
            OP_READ -> {
                val handle = reader.u32()
                val offset = reader.u64()
                val length = reader.u32()
                reader.requireEnd()
                if (length < 0) throw Malformed()
                // A response must fit one frame; a short read is legal for the daemon.
                val outcome = files.read(handle, offset, minOf(length, MAX_READ))
                writer.i32(outcome.errno)
                outcome.value?.let { writer.u32(it.size).raw(it) }
            }
            OP_WRITE -> {
                val handle = reader.u32()
                val offset = reader.u64()
                val count = reader.u32()
                val bytes = reader.raw(count)
                reader.requireEnd()
                val outcome = files.write(handle, offset, bytes)
                writer.i32(outcome.errno)
                outcome.value?.let { writer.u32(it) }
            }
            OP_RELEASE -> {
                val handle = reader.u32()
                reader.requireEnd()
                writer.i32(files.release(handle))
            }
            OP_UNLINK -> writer.i32(files.unlink(reader.string().also { reader.requireEnd() }))
            OP_MKDIR -> {
                val path = reader.string()
                val mode = reader.u32()
                reader.requireEnd()
                writer.i32(files.mkdir(path, mode))
            }
            OP_RMDIR -> writer.i32(files.rmdir(reader.string().also { reader.requireEnd() }))
            OP_RENAME -> {
                val old = reader.string()
                val new = reader.string()
                val flags = reader.u32()
                reader.requireEnd()
                writer.i32(files.rename(old, new, flags))
            }
            OP_TRUNCATE -> {
                val byHandle = reader.u8() != 0
                val handle = reader.u32()
                val path = reader.string()
                val size = reader.u64()
                reader.requireEnd()
                writer.i32(if (byHandle) files.truncate(handle, size) else files.truncate(path, size))
            }
            OP_UTIMENS -> {
                val path = reader.string()
                val atime = reader.u64()
                val mtime = reader.u64()
                reader.requireEnd()
                writer.i32(files.utimens(path, atime, mtime))
            }
            OP_FSYNC -> {
                val handle = reader.u32()
                val datasync = reader.u32()
                reader.requireEnd()
                writer.i32(files.fsync(handle, datasync != 0))
            }
            OP_STATFS -> {
                reader.requireEnd()
                val stat = StatFs(root.path)
                writer.i32(0)
                    .u64(stat.blockCountLong)
                    .u64(stat.freeBlocksLong)
                    .u64(stat.availableBlocksLong)
                    // StatFs reports no inode counts; zero is statvfs for "not available".
                    .u64(0).u64(0)
                    .u32(stat.blockSizeLong.toInt())
                    .u32(NAME_MAX)
            }
            OP_ACCESS -> {
                val path = reader.string()
                val mask = reader.u32()
                reader.requireEnd()
                writer.i32(files.access(path, mask))
            }
            OP_CHMOD -> {
                val path = reader.string()
                val mode = reader.u32()
                reader.requireEnd()
                writer.i32(files.chmod(path, mode))
            }
            OP_READLINK -> {
                val outcome = files.readlink(reader.string().also { reader.requireEnd() })
                val target = outcome.value
                if (target != null && target.toByteArray(Charsets.UTF_8).size > 0xFFFF) {
                    writer.i32(StorageFiles.EINVAL)
                } else {
                    writer.i32(outcome.errno)
                    target?.let { writer.string(it) }
                }
            }
            OP_SYMLINK -> {
                val target = reader.string()
                val path = reader.string()
                reader.requireEnd()
                writer.i32(files.symlink(target, path))
            }
            OP_FLUSH -> {
                val handle = reader.u32()
                reader.requireEnd()
                writer.i32(files.flush(handle))
            }
            else -> writer.i32(StorageFiles.EINVAL)
        }
        val response = writer.bytes()
        if (response.size >= 4) {
            val errno = ((response[0].toInt() and 0xFF) shl 24) or
                ((response[1].toInt() and 0xFF) shl 16) or
                ((response[2].toInt() and 0xFF) shl 8) or (response[3].toInt() and 0xFF)
            // ENOENT is routine during path walks; everything else is worth a log line.
            if (errno != 0 && errno != StorageFiles.ENOENT) {
                logError(op, logPath, errno, files.errorSource ?: "storage-files")
            }
        }
        return response
    }

    /**
     * Plain-text state for `appine-setup-storage` to print when the mount is unusable,
     * so the user can paste the exact refusal source without adb/logcat. Bypasses the
     * gate (like setup/status) and runs the same [StorageFiles] operations the daemon
     * needs, naming each errno and its source. Paths only, never contents.
     */
    private fun diagnosticReport(files: StorageFiles): String {
        fun probe(label: String, run: () -> Pair<Int, String>): String {
            files.errorSource = null
            val (errno, detail) = try {
                run()
            } catch (e: Exception) {
                StorageFiles.EIO to "threw $e"
            }
            val source = files.errorSource
            return "$label errno=$errno" + (if (detail.isEmpty()) "" else " $detail") +
                (if (source == null) "" else " source=$source")
        }
        val canonical = runCatching { root.canonicalPath }.getOrNull()
        return buildString {
            appendLine("appine-storage-diag v1")
            appendLine("permissionGranted=${permissionGranted()}")
            appendLine("privacyLocked=${privacyLocked()}")
            appendLine("storageUsableCached=${usableCached} probeNow=${probeUsable(root)}")
            appendLine("root=${root.path} canonical=$canonical exists=${root.exists()} " +
                "isDirectory=${root.isDirectory} canRead=${root.canRead()} " +
                "canWrite=${root.canWrite()} canExecute=${root.canExecute()} " +
                "listCount=${root.list()?.size}")
            appendLine(probe("statRoot") {
                val o = files.stat("")
                o.errno to "mode=${o.value?.mode?.toString(8)}"
            })
            appendLine(probe("listRoot") {
                val o = files.list("")
                o.errno to "count=${o.value?.size}"
            })
            appendLine(probe("statDownload") {
                val o = files.stat("Download")
                o.errno to "mode=${o.value?.mode?.toString(8)}"
            })
            appendLine(probe("accessRoot") { files.access("", 7) to "" })
            appendLine(probe("accessDownload") { files.access("Download", 7) to "" })
            appendLine("lastError=${lastError ?: "none"}")
        }.trimEnd()
    }

    // ---- Framing -----------------------------------------------------------

    /**
     * Reads one frame, or null on a clean end of stream. A length above [MAX_FRAME] (or a
     * zero-length payload, which cannot hold an op) closes the connection by throwing, as
     * does a stream that ends mid-frame.
     */
    private fun readFrame(input: InputStream): ByteArray? {
        val header = ByteArray(4)
        var read = 0
        while (read < 4) {
            val count = input.read(header, read, 4 - read)
            if (count < 0) {
                if (read == 0) return null
                throw EOFException("frame header truncated")
            }
            read += count
        }
        val length = ((header[0].toInt() and 0xFF) shl 24) or
            ((header[1].toInt() and 0xFF) shl 16) or
            ((header[2].toInt() and 0xFF) shl 8) or
            (header[3].toInt() and 0xFF)
        if (length <= 0 || length > MAX_FRAME) throw IOException("frame length $length")
        val payload = ByteArray(length)
        read = 0
        while (read < length) {
            val count = input.read(payload, read, length - read)
            if (count < 0) throw EOFException("frame payload truncated")
            read += count
        }
        return payload
    }

    private fun writeFrame(output: OutputStream, payload: ByteArray) {
        val header = byteArrayOf(
            (payload.size ushr 24).toByte(),
            (payload.size ushr 16).toByte(),
            (payload.size ushr 8).toByte(),
            payload.size.toByte(),
        )
        output.write(header)
        output.write(payload)
        output.flush()
    }

    /** A request payload that does not parse; the connection cannot continue. */
    private class Malformed : Exception()

    /** Bounds-checked big-endian reader over one request payload. */
    private class Reader(private val bytes: ByteArray) {
        private var position = 0

        private fun take(count: Int): ByteArray {
            if (count < 0 || position + count > bytes.size) throw Malformed()
            val slice = bytes.copyOfRange(position, position + count)
            position += count
            return slice
        }

        fun u8(): Int = take(1)[0].toInt() and 0xFF

        fun u32(): Int {
            val b = take(4)
            return ((b[0].toInt() and 0xFF) shl 24) or ((b[1].toInt() and 0xFF) shl 16) or
                ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
        }

        fun u64(): Long {
            var value = 0L
            for (byte in take(8)) value = (value shl 8) or (byte.toLong() and 0xFF)
            return value
        }

        fun string(): String {
            val length = (u8() shl 8) or u8()
            return String(take(length), Charsets.UTF_8)
        }

        /** The next string field without consuming it, for diagnostic logging only. */
        fun peekString(): String? {
            if (bytes.size - position < 2) return null
            val length = ((bytes[position].toInt() and 0xFF) shl 8) or
                (bytes[position + 1].toInt() and 0xFF)
            if (bytes.size - position - 2 < length) return null
            return String(bytes, position + 2, length, Charsets.UTF_8)
        }

        fun raw(count: Int): ByteArray = take(count)

        fun requireEnd() {
            if (position != bytes.size) throw Malformed()
        }
    }

    /** Big-endian response builder; fields follow the errno only on success. */
    private class Writer {
        private val bytes = ByteArrayOutputStream()

        fun u8(value: Int): Writer = apply { bytes.write(value) }

        fun u32(value: Int): Writer = apply {
            bytes.write(value ushr 24)
            bytes.write(value ushr 16)
            bytes.write(value ushr 8)
            bytes.write(value)
        }

        fun i32(value: Int): Writer = u32(value)

        fun u64(value: Long): Writer = apply {
            for (shift in 56 downTo 0 step 8) bytes.write((value ushr shift).toInt())
        }

        fun string(value: String): Writer = apply {
            val encoded = value.toByteArray(Charsets.UTF_8)
            u8(encoded.size ushr 8)
            u8(encoded.size)
            raw(encoded)
        }

        fun raw(value: ByteArray): Writer = apply { bytes.write(value) }

        fun attr(attr: StorageFiles.Attr): Writer =
            u32(attr.mode).u64(attr.size).u64(attr.mtimeMs).u64(attr.atimeMs)
                .u64(attr.ctimeMs).u64(attr.ino)

        /**
         * A listing that cannot fit one frame is truncated to the entries that fit; the
         * count names only those sent. Shared-storage directories that large are rare, and
         * an over-long frame would break the daemon's parser outright.
         */
        fun entries(entries: List<StorageFiles.Entry>): Writer = apply {
            val included = mutableListOf<StorageFiles.Entry>()
            var size = 4 + 4 // errno plus count
            for (entry in entries) {
                val nameBytes = entry.name.toByteArray(Charsets.UTF_8).size
                if (nameBytes > 0xFFFF) continue
                val entrySize = 2 + nameBytes + 4 + 8 + 8 + 8
                if (size + entrySize > MAX_FRAME) break
                size += entrySize
                included += entry
            }
            u32(included.size)
            for (entry in included) {
                string(entry.name).u32(entry.mode).u64(entry.ino).u64(entry.size).u64(entry.mtimeMs)
            }
        }

        fun bytes(): ByteArray = bytes.toByteArray()
    }

    companion object {
        const val CONFIG_PATH = "/etc/appine/storage"

        /** Whether all-files access is granted, so shared storage can be used directly. */
        fun permissionGranted(): Boolean = Environment.isExternalStorageManager()
        const val MAX_FRAME = 1024 * 1024

        // Setup/status answers: granted (daemon starting), permission missing, privacy locked.
        const val STATUS_GRANTED = 0
        const val STATUS_PERMISSION_MISSING = 1
        const val STATUS_PRIVACY_LOCKED = 2
        const val STATUS_RESTART_REQUIRED = 3

        @Volatile private var usableCached = false
        @Volatile private var usableCheckedAt = 0L

        /**
         * Whether direct file access to shared storage actually works in this
         * process, probed by creating and deleting a temporary file at the
         * storage root. Once true it stays true for the process (the mount
         * namespace does not revert); while false it is re-probed at most
         * every two seconds, so a grant that needs a process restart is
         * reported as [STATUS_RESTART_REQUIRED] rather than mounted broken.
         */
        fun storageUsable(): Boolean {
            if (usableCached) return true
            val now = SystemClock.elapsedRealtime()
            if (now - usableCheckedAt < 2000) return false
            usableCheckedAt = now
            usableCached = probeUsable(Environment.getExternalStorageDirectory())
            return usableCached
        }

        /**
         * One uncached usability probe against [root]; see [storageUsable]. Creating a
         * file of our own in the root is not enough evidence: scoped storage lets an app
         * create its own files while still refusing to list the root or touch other
         * directories, which is exactly the broken-mount state this probe exists to
         * detect. So probe the operations the mount actually needs: create a directory,
         * create a file inside it, and see both through a root listing.
         */
        internal fun probeUsable(root: File): Boolean {
            if (!root.isDirectory) return false
            val probeDir = File(root, ".appine-storage-probe-" + UUID.randomUUID())
            val probeFile = File(probeDir, "probe")
            return try {
                val usable = probeDir.mkdir() && probeFile.createNewFile() &&
                    root.list()?.contains(probeDir.name) == true &&
                    probeDir.list()?.contains(probeFile.name) == true
                if (!usable) {
                    Log.w(TAG, "storage probe failed root=${root.path} " +
                        "canRead=${root.canRead()} canWrite=${root.canWrite()} " +
                        "list=${root.list()?.size}")
                }
                usable
            } catch (e: Exception) {
                Log.w(TAG, "storage probe threw root=${root.path}", e)
                false
            } finally {
                runCatching { probeFile.delete() }
                runCatching { probeDir.delete() }
            }
        }

        private const val TAG = "AppineStorage"
        private const val MAX_READ = MAX_FRAME - 64
        private const val NAME_MAX = 255

        // Wire ops, fixed by the protocol shared with the guest daemon.
        private const val OP_AUTH = 1
        private const val OP_STAT = 2
        private const val OP_LIST = 3
        private const val OP_OPEN = 4
        private const val OP_READ = 5
        private const val OP_WRITE = 6
        private const val OP_RELEASE = 7
        private const val OP_UNLINK = 8
        private const val OP_MKDIR = 9
        private const val OP_RMDIR = 10
        private const val OP_RENAME = 11
        private const val OP_TRUNCATE = 12
        private const val OP_UTIMENS = 13
        private const val OP_FSYNC = 14
        private const val OP_STATFS = 15
        private const val OP_ACCESS = 16
        private const val OP_SETUP = 17
        private const val OP_STATUS = 18
        private const val OP_CHMOD = 19
        private const val OP_READLINK = 20
        private const val OP_SYMLINK = 21
        private const val OP_FLUSH = 22
        private const val OP_DIAG = 23
    }
}
