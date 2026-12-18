package io.github.mthli.appine

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.BasicFileAttributes

/**
 * Pure file operations for the live `/sdcard` bridge (the android/documents map): every
 * operation the guest FUSE daemon can ask for, performed with `java.io.File` under one root
 * (Android shared storage, `/storage/emulated/0`) and reported as a Linux errno plus data.
 * No Android APIs live here, so JVM unit tests run this class against a temporary directory;
 * [StorageBridge] owns sockets, framing, authentication and the permission/privacy gate, and
 * computes `statfs` itself.
 *
 * Paths are relative to the root, `/`-joined, with `""` naming the root itself. Absolute
 * paths, NUL bytes and empty, `.` or `..` segments are rejected with `EINVAL`. Containment
 * is then checked on canonical paths: a symlink inside shared storage that points outside
 * the root is refused (`EACCES`) for every operation that would follow it, including through
 * an intermediate directory component, while operations on the link itself (unlink, rename,
 * readlink, listing it) stay allowed. Creating a symlink whose target points outside is
 * allowed; following it later is not. The check and the operation are not atomic, so a
 * hostile local app swapping a directory for a symlink between them could still escape;
 * shared storage is world-writable by design and this matches Termux's exposure.
 *
 * Android restricts parts of the tree (notably other apps' `Android/data` and
 * `Android/obb`) even with all-files access; those refusals surface as `EACCES`/`EIO`.
 * Modes are synthetic (directories `040777`, files `0100666` plus `0111` when executable,
 * symlinks `0120777`) because emulated storage keeps no Unix permissions; `chmod` is
 * best-effort and always succeeds. There are no hard links. One instance serves one bridge
 * connection, so its open handles die with that connection.
 */
internal class StorageFiles(private val root: File) {

    /** One operation's outcome: a Linux errno (0 on success) and, on success, its data. */
    class Outcome<T>(val errno: Int, val value: T?) {
        companion object {
            fun <T> ok(value: T) = Outcome(0, value)
            fun <T> error(errno: Int) = Outcome<T>(errno, null)
        }
    }

    /** `stat` fields as the wire protocol carries them; times are epoch milliseconds. */
    data class Attr(
        val mode: Int,
        val size: Long,
        val mtimeMs: Long,
        val atimeMs: Long,
        val ctimeMs: Long,
        val ino: Long,
    )

    /** One directory entry, `lstat`-like: a symlink reports its own mode and target length. */
    data class Entry(
        val name: String,
        val mode: Int,
        val ino: Long,
        val size: Long,
        val mtimeMs: Long,
    )

    /** A successful [open]: the connection-local handle and the file's attributes. */
    data class Opened(val handle: Int, val attr: Attr)

    private class OpenFile(
        val file: RandomAccessFile,
        val path: String,
        val readable: Boolean,
        val writable: Boolean,
        val append: Boolean,
    )

    private val rootCanonical: File = root.canonicalFile
    private val handles = mutableMapOf<Int, OpenFile>()

    /**
     * Where the last `EACCES` came from, for bridge diagnostic logging: the same errno
     * reaches the guest whether containment, Android itself, or a synthetic check refused,
     * and only this distinguishes them in logcat. Set on the connection's own thread.
     */
    var errorSource: String? = null
    private var nextHandle = 1

    // ---- Path resolution -------------------------------------------------

    /** Validates the wire path shape; returns an errno, 0 when the shape is acceptable. */
    private fun validate(path: String): Int {
        if (path.isEmpty()) return 0
        if (path.startsWith('/') || path.contains('\u0000')) return EINVAL
        for (segment in path.split('/')) {
            if (segment.isEmpty() || segment == "." || segment == "..") return EINVAL
        }
        return 0
    }

    private fun lexical(path: String): File = if (path.isEmpty()) root else File(root, path)

    /**
     * Whether [file] (always built lexically under [root] by [lexical], or the root
     * itself) stays inside the root once symlinks are followed.
     *
     * This deliberately does not compare canonical prefixes: on Android the root
     * (`/storage/emulated/0`) and a child can canonicalize through different aliases
     * (`/storage/self/primary`, `/mnt/user/0/primary`, bind mounts), and
     * `Files.isSameFile` on those ancestors can throw `AccessDeniedException` even
     * with all-files access — either failure refused every child with `EACCES` while
     * the root itself listed fine. Instead walk the lexical components under the
     * root: a plain component cannot escape, and a symlink component is accepted
     * only when its target resolves back inside (lexically under the root or its
     * canonical form, or by ancestor identity when that check is readable).
     */
    private fun contained(file: File): Boolean {
        if (file.path == root.path) return true
        val prefix = root.path + File.separator
        if (!file.path.startsWith(prefix)) {
            errorSource = "containment-lexical root=${root.path} file=${file.path}"
            return false
        }
        var current = root
        for (segment in file.path.removePrefix(prefix).split(File.separator)) {
            current = File(current, segment)
            if (!Files.isSymbolicLink(current.toPath())) continue
            val target = try {
                Files.readSymbolicLink(current.toPath())
            } catch (e: Exception) {
                errorSource = "containment-readlink file=${current.path} error=$e"
                return false
            }
            val resolved = if (target.isAbsolute) {
                target.toFile()
            } else {
                File(current.parentFile ?: root, target.toString())
            }
            if (!targetInside(resolved)) {
                errorSource = "containment-symlink root=${root.path} " +
                    "rootCanonical=${rootCanonical.path} file=${file.path} " +
                    "link=${current.path} target=${resolved.path} " +
                    "canonical=${runCatching { resolved.canonicalPath }.getOrNull()}"
                return false
            }
            // Continue the walk from the resolved location for deeper components.
            current = resolved
        }
        return true
    }

    /** Whether a symlink [target] resolves inside the root, by any readable evidence. */
    private fun targetInside(target: File): Boolean {
        val lexical = target.absoluteFile.toPath().normalize().toFile()
        if (lexical.path == root.absolutePath ||
            lexical.path.startsWith(root.absolutePath + File.separator) ||
            lexical.path == rootCanonical.path ||
            lexical.path.startsWith(rootCanonical.path + File.separator)
        ) {
            return true
        }
        val canonical = runCatching { target.canonicalFile }.getOrNull() ?: return false
        if (canonical == rootCanonical ||
            canonical.path.startsWith(rootCanonical.path + File.separator) ||
            canonical.path == root.absolutePath ||
            canonical.path.startsWith(root.absolutePath + File.separator)
        ) {
            return true
        }
        var ancestor: File? = canonical
        while (ancestor != null) {
            try {
                if (Files.isSameFile(ancestor.toPath(), root.toPath())) return true
            } catch (_: Exception) {
                // Ancestor identity may be unreadable on Android; prefixes already failed.
            }
            ancestor = ancestor.parentFile
        }
        return false
    }

    /**
     * Resolves [path] to the host file, enforcing canonical containment. With
     * [followFinal] false the final component may be a symlink pointing anywhere (only its
     * parent must stay inside), for operations on the link itself.
     */
    private fun resolve(path: String, followFinal: Boolean): Outcome<File> {
        val invalid = validate(path)
        if (invalid != 0) return Outcome.error(invalid)
        val file = lexical(path)
        val target = if (followFinal || path.isEmpty() || !Files.isSymbolicLink(file.toPath())) {
            file
        } else {
            file.parentFile ?: root
        }
        if (!contained(target)) return Outcome.error(EACCES)
        return Outcome.ok(file)
    }

    private fun lexists(file: File): Boolean =
        Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)

    /**
     * The errno for a path that does not resolve: `ENOTDIR` when an intermediate component
     * exists but is not a directory, else `ENOENT`.
     */
    private fun missingErrno(path: String): Int {
        if (path.isEmpty()) return ENOENT
        var current = root
        val segments = path.split('/')
        for ((index, segment) in segments.withIndex()) {
            current = File(current, segment)
            if (!lexists(current)) return ENOENT
            if (index < segments.lastIndex && !current.isDirectory) return ENOTDIR
        }
        return ENOENT
    }

    /**
     * The errno when following [file] finds nothing: `ELOOP` for a symlink loop, else
     * [missingErrno] (`ENOENT`/`ENOTDIR`, including a dangling symlink's missing target).
     */
    private fun missingFollowErrno(path: String, file: File): Int {
        // Walk the final symlink chain by hand: java.nio reports a loop as a generic
        // FileSystemException whose message differs between the JVM and Android.
        var current = file
        val visited = mutableSetOf<String>()
        repeat(40) {
            if (!Files.isSymbolicLink(current.toPath())) return missingErrno(path)
            if (!visited.add(current.absoluteFile.toPath().normalize().toString())) return ELOOP
            val target = try {
                Files.readSymbolicLink(current.toPath())
            } catch (_: Exception) {
                return missingErrno(path)
            }
            current = if (target.isAbsolute) {
                target.toFile()
            } else {
                File(current.parentFile ?: root, target.toString())
            }
        }
        return ELOOP
    }

    /** Checks the parent of a to-be-created [path]; returns an errno, 0 when it is usable. */
    private fun parentErrno(path: String): Int {
        val parentPath = path.substringBeforeLast('/', "")
        val parent = lexical(parentPath)
        if (!parent.exists()) return missingErrno(parentPath)
        if (!parent.isDirectory) return ENOTDIR
        return 0
    }

    /** Stable inode number: FNV-1a 64 over the absolute lexical path; the root is 1. */
    private fun ino(path: String): Long {
        if (path.isEmpty()) return 1L
        var hash = -3750763034362895579L // FNV-1a 64 offset basis
        for (byte in lexical(path).absolutePath.toByteArray(Charsets.UTF_8)) {
            hash = hash xor (byte.toLong() and 0xFF)
            hash *= 1099511628211L // FNV prime; overflow wraps, as intended
        }
        return if (hash == 0L || hash == 1L) 2L else hash
    }

    private fun modeOf(file: File, follow: Boolean): Int = when {
        !follow && Files.isSymbolicLink(file.toPath()) -> MODE_LINK
        file.isDirectory -> MODE_DIR
        else -> MODE_FILE or if (file.canExecute()) MODE_EXEC else 0
    }

    private fun attr(path: String, file: File, follow: Boolean): Attr {
        val mtime = file.lastModified()
        var atime = mtime
        var ctime = mtime
        try {
            val attributes = if (follow) {
                Files.readAttributes(file.toPath(), BasicFileAttributes::class.java)
            } else {
                Files.readAttributes(
                    file.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS,
                )
            }
            atime = attributes.lastAccessTime().toMillis()
            ctime = attributes.creationTime().toMillis()
        } catch (_: Exception) {
            // Some filesystems report no attributes; mtime stands in for all three times.
        }
        val size = when {
            !follow && Files.isSymbolicLink(file.toPath()) -> try {
                Files.readSymbolicLink(file.toPath()).toString()
                    .toByteArray(Charsets.UTF_8).size.toLong()
            } catch (_: Exception) {
                0L
            }
            file.isDirectory -> DIR_SIZE
            else -> file.length()
        }
        return Attr(modeOf(file, follow), size, mtime, atime, ctime, ino(path))
    }

    private fun ioErrno(e: IOException): Int = when {
        e is SecurityException -> EACCES
        e.message?.contains("No space", ignoreCase = true) == true -> ENOSPC
        e.message?.contains("Permission denied", ignoreCase = true) == true -> EACCES
        e.message?.contains("Read-only", ignoreCase = true) == true -> EROFS
        else -> EIO
    }

    // ---- Metadata operations ---------------------------------------------

    /** `stat`, following symlinks; a broken link is `ENOENT`, as on Linux. */
    fun stat(path: String): Outcome<Attr> {
        val file = resolve(path, followFinal = true).let {
            if (it.errno != 0) return Outcome.error(it.errno)
            it.value!!
        }
        if (!file.exists()) return Outcome.error(missingFollowErrno(path, file))
        return Outcome.ok(attr(path, file, follow = true))
    }

    /** Directory listing with `lstat`-like entries, sorted by name for determinism. */
    fun list(path: String): Outcome<List<Entry>> {
        val file = resolve(path, followFinal = true).let {
            if (it.errno != 0) return Outcome.error(it.errno)
            it.value!!
        }
        if (!file.exists()) return Outcome.error(missingFollowErrno(path, file))
        if (!file.isDirectory) return Outcome.error(ENOTDIR)
        val children = file.listFiles() ?: run {
            errorSource = "listFiles null canRead=${file.canRead()} path=${file.path}"
            return Outcome.error(if (file.canRead()) EIO else EACCES)
        }
        val entries = children.map { child ->
            val childPath = if (path.isEmpty()) child.name else "$path/${child.name}"
            val childAttr = attr(childPath, child, follow = false)
            Entry(child.name, childAttr.mode, childAttr.ino, childAttr.size, childAttr.mtimeMs)
        }.sortedBy { it.name }
        return Outcome.ok(entries)
    }

    fun access(path: String, mask: Int): Int {
        if (mask and 7.inv() != 0) return EINVAL
        val resolved = resolve(path, followFinal = true)
        if (resolved.errno != 0) return resolved.errno
        val file = resolved.value!!
        if (!file.exists()) return missingFollowErrno(path, file)
        // Modes here are synthetic (040777/0100666, plus execute when the host file is
        // executable) and the guest kernel already checks them under
        // default_permissions. File.canRead/canWrite/canExecute on emulated storage do
        // not reliably mirror all-files access (canExecute in particular reports false
        // for directories the app may freely traverse), so consulting them here only
        // manufactures EACCES for paths the bridge can in fact serve. Existence plus
        // containment is the whole check; real refusals surface on the operation itself.
        return 0
    }

    /** Best-effort: emulated storage keeps no mode bits, so this always succeeds. */
    fun chmod(path: String, mode: Int): Int {
        val resolved = resolve(path, followFinal = true)
        if (resolved.errno != 0) return resolved.errno
        val file = resolved.value!!
        if (!file.exists()) return missingFollowErrno(path, file)
        file.setReadable(mode and 0x124 != 0, false) // any of 0444
        file.setWritable(mode and 0x92 != 0, false) // any of 0222
        file.setExecutable(mode and MODE_EXEC != 0, false)
        return 0
    }

    /**
     * Sets mtime ([mtimeMs] -1 keeps, -2 means now); atime is accepted and ignored, as
     * `java.io.File` cannot set it and emulated storage would not keep it anyway.
     */
    fun utimens(path: String, atimeMs: Long, mtimeMs: Long): Int {
        if (atimeMs < -2 || mtimeMs < -2) return EINVAL
        val resolved = resolve(path, followFinal = true)
        if (resolved.errno != 0) return resolved.errno
        val file = resolved.value!!
        if (!file.exists()) return missingFollowErrno(path, file)
        if (mtimeMs == -1L) return 0
        val whenMs = if (mtimeMs == -2L) System.currentTimeMillis() else mtimeMs
        return if (file.setLastModified(whenMs)) 0 else EACCES
    }

    fun readlink(path: String): Outcome<String> {
        val resolved = resolve(path, followFinal = false)
        if (resolved.errno != 0) return Outcome.error(resolved.errno)
        val file = resolved.value!!
        if (!lexists(file)) return Outcome.error(missingErrno(path))
        if (!Files.isSymbolicLink(file.toPath())) return Outcome.error(EINVAL)
        return try {
            Outcome.ok(Files.readSymbolicLink(file.toPath()).toString())
        } catch (e: IOException) {
            Outcome.error(ioErrno(e))
        }
    }

    fun symlink(target: String, path: String): Int {
        if (target.isEmpty() || target.contains('\u0000')) return EINVAL
        if (path.isEmpty()) return EEXIST
        val resolved = resolve(path, followFinal = false)
        if (resolved.errno != 0) return resolved.errno
        val file = resolved.value!!
        if (lexists(file)) return EEXIST
        val parent = parentErrno(path)
        if (parent != 0) return parent
        return try {
            Files.createSymbolicLink(file.toPath(), File(target).toPath())
            0
        } catch (_: UnsupportedOperationException) {
            EPERM
        } catch (e: IOException) {
            // Shared storage often refuses symlinks outright; that is EPERM to the guest.
            if (ioErrno(e) == EIO) EPERM else ioErrno(e)
        }
    }

    // ---- Namespace operations --------------------------------------------

    fun mkdir(path: String, mode: Int): Int {
        if (path.isEmpty()) return EEXIST
        val resolved = resolve(path, followFinal = false)
        if (resolved.errno != 0) return resolved.errno
        val file = resolved.value!!
        if (lexists(file)) return EEXIST
        val parent = parentErrno(path)
        if (parent != 0) return parent
        if (!file.mkdir()) {
            if (lexists(file)) return EEXIST
            errorSource = "mkdir refused path=${file.path} parentCanWrite=" +
                "${file.parentFile?.canWrite()}"
            return EACCES
        }
        file.setExecutable(mode and MODE_EXEC != 0, false)
        return 0
    }

    fun rmdir(path: String): Int {
        if (path.isEmpty()) return EINVAL // the storage root itself cannot be removed
        val resolved = resolve(path, followFinal = false)
        if (resolved.errno != 0) return resolved.errno
        val file = resolved.value!!
        if (!lexists(file)) return missingErrno(path)
        if (Files.isSymbolicLink(file.toPath()) || !file.isDirectory) return ENOTDIR
        val children = file.list()
        if (children == null) return EACCES
        if (children.isNotEmpty()) return ENOTEMPTY
        return if (file.delete()) 0 else EACCES
    }

    fun unlink(path: String): Int {
        val resolved = resolve(path, followFinal = false)
        if (resolved.errno != 0) return resolved.errno
        val file = resolved.value!!
        if (!lexists(file)) return missingErrno(path)
        if (!Files.isSymbolicLink(file.toPath()) && file.isDirectory) return EISDIR
        return if (file.delete()) 0 else EACCES
    }

    /**
     * Rename within the root. `NOREPLACE` (flag 1) fails with `EEXIST` when the target
     * exists; `EXCHANGE` (flag 2) is unsupported (`EINVAL`). Replacing follows POSIX: a
     * file replaces a file, a directory replaces an empty directory only. `renameTo` does
     * the work; when it refuses (cross-device, or a target it will not replace), the target
     * is removed first and the rename retried, then a copy-and-delete fallback runs, so a
     * replaced target is briefly absent — best effort, documented in the module map.
     */
    fun rename(oldPath: String, newPath: String, flags: Int): Int {
        if (flags and FLAG_EXCHANGE != 0) return EINVAL
        if (oldPath.isEmpty() || newPath.isEmpty()) return EINVAL
        val oldResolved = resolve(oldPath, followFinal = false)
        if (oldResolved.errno != 0) return oldResolved.errno
        val newResolved = resolve(newPath, followFinal = false)
        if (newResolved.errno != 0) return newResolved.errno
        val old = oldResolved.value!!
        val new = newResolved.value!!
        if (!lexists(old)) return missingErrno(oldPath)
        if (oldPath == newPath) return 0
        val oldIsDir = !Files.isSymbolicLink(old.toPath()) && old.isDirectory
        if (oldIsDir && newPath.startsWith("$oldPath/")) return EINVAL
        val parent = parentErrno(newPath)
        if (parent != 0) return parent
        if (lexists(new)) {
            if (flags and FLAG_NOREPLACE != 0) return EEXIST
            val newIsDir = !Files.isSymbolicLink(new.toPath()) && new.isDirectory
            if (oldIsDir && !newIsDir) return ENOTDIR
            if (!oldIsDir && newIsDir) return EISDIR
            if (newIsDir && new.list()?.isNotEmpty() == true) return ENOTEMPTY
        }
        if (old.renameTo(new)) return 0
        // renameTo refused: clear a replaceable target and retry, then copy as a last resort.
        if (lexists(new) && !deleteTree(new)) return EACCES
        if (old.renameTo(new)) return 0
        val copied = copyTree(old, new)
        if (copied != 0) {
            deleteTree(new)
            return copied
        }
        return if (deleteTree(old)) 0 else EIO
    }

    private fun deleteTree(file: File): Boolean {
        if (!Files.isSymbolicLink(file.toPath()) && file.isDirectory) {
            val children = file.listFiles() ?: return false
            for (child in children) if (!deleteTree(child)) return false
        }
        return file.delete()
    }

    /** Copy fallback for rename: files, symlinks and directory trees, best-effort metadata. */
    private fun copyTree(source: File, target: File): Int {
        return try {
            when {
                Files.isSymbolicLink(source.toPath()) -> {
                    Files.createSymbolicLink(
                        target.toPath(), Files.readSymbolicLink(source.toPath()),
                    )
                    0
                }
                source.isDirectory -> {
                    if (!target.mkdir() && !target.isDirectory) return EACCES
                    val children = source.listFiles() ?: return EACCES
                    for (child in children) {
                        val errno = copyTree(child, File(target, child.name))
                        if (errno != 0) return errno
                    }
                    target.setLastModified(source.lastModified())
                    0
                }
                else -> {
                    source.inputStream().use { input ->
                        target.outputStream().use { output -> input.copyTo(output) }
                    }
                    target.setExecutable(source.canExecute(), false)
                    target.setLastModified(source.lastModified())
                    0
                }
            }
        } catch (e: IOException) {
            ioErrno(e)
        } catch (_: UnsupportedOperationException) {
            EPERM
        }
    }

    // ---- Open files --------------------------------------------------------

    /**
     * Opens [path] per Linux flags: access mode in the low two bits, `O_CREAT`, `O_EXCL`,
     * `O_TRUNC`, `O_APPEND`, `O_DIRECTORY`. Directories always fail with `EISDIR` — the
     * daemon lists them instead. `RandomAccessFile` has no write-only mode, so write-only
     * opens use `rw` and the readable flag enforces the access mode on [read].
     */
    fun open(path: String, flags: Int, mode: Int): Outcome<Opened> {
        val accessMode = flags and 3
        if (accessMode == 3) return Outcome.error(EINVAL)
        val create = flags and O_CREAT != 0
        val exclusive = flags and O_EXCL != 0
        // An existing final symlink with O_CREAT|O_EXCL is EEXIST even when it points
        // outside the root, so that check precedes the containment check.
        val invalid = validate(path)
        if (invalid != 0) return Outcome.error(invalid)
        val lexicalFile = lexical(path)
        if (create && exclusive && lexists(lexicalFile)) return Outcome.error(EEXIST)
        val resolved = resolve(path, followFinal = true)
        if (resolved.errno != 0) return Outcome.error(resolved.errno)
        val file = resolved.value!!
        if (file.isDirectory) return Outcome.error(EISDIR)
        if (!file.exists()) {
            if (lexists(file)) {
                // A dangling symlink: O_CREAT creates its target (containment already
                // checked the canonical target), anything else is ENOENT/ELOOP.
                if (!create) return Outcome.error(missingFollowErrno(path, file))
                if (flags and O_DIRECTORY != 0) return Outcome.error(EINVAL)
                val loop = missingFollowErrno(path, file)
                if (loop == ELOOP) return Outcome.error(ELOOP)
                val canonical = file.canonicalFile
                val parent = canonical.parentFile
                if (parent == null || !parent.exists()) return Outcome.error(ENOENT)
                if (!parent.isDirectory) return Outcome.error(ENOTDIR)
                if (accessMode == 0) {
                    // Read-only O_CREAT still creates the target; "rw" below would too,
                    // but a read-only open must not need write permission afterwards.
                    try {
                        canonical.createNewFile()
                    } catch (e: IOException) {
                        return Outcome.error(ioErrno(e))
                    }
                }
            } else if (!create) return Outcome.error(missingErrno(path))
            else {
                if (flags and O_DIRECTORY != 0) return Outcome.error(EINVAL)
                val parent = parentErrno(path)
                if (parent != 0) return Outcome.error(parent)
                try {
                    if (!file.createNewFile()) {
                        return Outcome.error(if (lexists(file)) EEXIST else EACCES)
                    }
                } catch (e: IOException) {
                    return Outcome.error(ioErrno(e))
                }
                file.setExecutable(mode and MODE_EXEC != 0, false)
            }
        } else if (flags and O_DIRECTORY != 0) {
            return Outcome.error(ENOTDIR)
        }
        val readable = accessMode != 1
        val writable = accessMode != 0
        val raf = try {
            RandomAccessFile(file, if (writable) "rw" else "r")
        } catch (_: IOException) {
            // Missing was handled above; an open refusal here is a permission problem.
            return Outcome.error(EACCES)
        }
        try {
            if (flags and O_TRUNC != 0 && writable) raf.setLength(0)
        } catch (e: IOException) {
            raf.close()
            return Outcome.error(ioErrno(e))
        }
        val handle = synchronized(handles) {
            var id = nextHandle
            while (id in handles) id = if (id == Int.MAX_VALUE) 1 else id + 1
            nextHandle = if (id == Int.MAX_VALUE) 1 else id + 1
            handles[id] = OpenFile(raf, path, readable, writable, flags and O_APPEND != 0)
            id
        }
        return Outcome.ok(Opened(handle, attr(path, file, follow = true)))
    }

    private fun openFile(handle: Int): OpenFile? = synchronized(handles) { handles[handle] }

    fun read(handle: Int, offset: Long, length: Int): Outcome<ByteArray> {
        val open = openFile(handle) ?: return Outcome.error(EBADF)
        if (!open.readable) return Outcome.error(EBADF)
        if (offset < 0 || length < 0) return Outcome.error(EINVAL)
        val buffer = ByteArray(length)
        return try {
            val count = synchronized(open) {
                open.file.seek(offset)
                var total = 0
                while (total < length) {
                    val read = open.file.read(buffer, total, length - total)
                    if (read < 0) break
                    total += read
                }
                total
            }
            Outcome.ok(if (count == length) buffer else buffer.copyOf(count))
        } catch (e: IOException) {
            Outcome.error(ioErrno(e))
        }
    }

    fun write(handle: Int, offset: Long, bytes: ByteArray): Outcome<Int> {
        val open = openFile(handle) ?: return Outcome.error(EBADF)
        if (!open.writable) return Outcome.error(EBADF)
        if (offset < 0) return Outcome.error(EINVAL)
        return try {
            synchronized(open) {
                // O_APPEND ignores the offset and writes at the current end, atomically
                // enough under the handle lock for one connection's requests.
                open.file.seek(if (open.append) open.file.length() else offset)
                open.file.write(bytes)
            }
            Outcome.ok(bytes.size)
        } catch (e: IOException) {
            Outcome.error(ioErrno(e))
        }
    }

    fun release(handle: Int): Int {
        val open = synchronized(handles) { handles.remove(handle) } ?: return EBADF
        try {
            open.file.close()
        } catch (_: IOException) {
            // The handle is gone either way; release reports success like close(2) cleanup.
        }
        return 0
    }

    /** Writes are unbuffered, so flush only validates the handle. */
    fun flush(handle: Int): Int = if (openFile(handle) == null) EBADF else 0

    fun fsync(handle: Int, datasync: Boolean): Int {
        val open = openFile(handle) ?: return EBADF
        if (!open.writable) return EINVAL
        return try {
            // fd.sync() covers both; there is no cheaper datasync through java.io.
            open.file.fd.sync()
            0
        } catch (e: IOException) {
            ioErrno(e)
        }
    }

    fun truncate(handle: Int, size: Long): Int {
        val open = openFile(handle) ?: return EBADF
        if (!open.writable) return EBADF
        if (size < 0) return EINVAL
        return try {
            synchronized(open) { open.file.setLength(size) }
            0
        } catch (e: IOException) {
            ioErrno(e)
        }
    }

    fun truncate(path: String, size: Long): Int {
        if (size < 0) return EINVAL
        val resolved = resolve(path, followFinal = true)
        if (resolved.errno != 0) return resolved.errno
        val file = resolved.value!!
        if (!file.exists()) return missingFollowErrno(path, file)
        if (file.isDirectory) return EISDIR
        return try {
            RandomAccessFile(file, "rw").use { it.setLength(size) }
            0
        } catch (_: IOException) {
            EACCES
        }
    }

    /** Closes every open handle; the bridge calls this when a connection ends. */
    fun closeAll() {
        val open = synchronized(handles) {
            val copy = handles.values.toList()
            handles.clear()
            copy
        }
        for (file in open) {
            try {
                file.file.close()
            } catch (_: IOException) {
                // Closing on disconnect is best-effort; nothing can be reported.
            }
        }
    }

    companion object {
        // Linux errnos, as the wire protocol carries them.
        const val EPERM = 1
        const val ENOENT = 2
        const val EIO = 5
        const val EBADF = 9
        const val EACCES = 13
        const val EEXIST = 17
        const val ENOTDIR = 20
        const val EISDIR = 21
        const val EINVAL = 22
        const val ENOSPC = 28
        const val EROFS = 30
        const val ENOTEMPTY = 39
        const val ELOOP = 40

        // Linux open flags the daemon may pass.
        const val O_CREAT = 0x40
        const val O_EXCL = 0x80
        const val O_TRUNC = 0x200
        const val O_APPEND = 0x400
        const val O_DIRECTORY = 0x10000

        // Rename flags: 1 RENAME_NOREPLACE, 2 RENAME_EXCHANGE (unsupported).
        const val FLAG_NOREPLACE = 1
        const val FLAG_EXCHANGE = 2

        // Synthetic modes: 040777, 0100666, 0120777 and the 0111 execute bits.
        private const val MODE_DIR = 0x4000 or 0x1FF
        private const val MODE_FILE = 0x8000 or 0x1B6
        private const val MODE_LINK = 0xA000 or 0x1FF
        private const val MODE_EXEC = 0x49
        private const val DIR_SIZE = 4096L
    }
}
