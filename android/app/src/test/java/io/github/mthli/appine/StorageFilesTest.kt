package io.github.mthli.appine

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files

/**
 * [StorageFiles] against a temporary directory: the pure core of the live `/sdcard`
 * bridge, exercised without Android. Errnos are Linux numbers, as on the wire.
 */
class StorageFilesTest {
    @get:Rule
    val folder = TemporaryFolder()

    private fun files(): StorageFiles = StorageFiles(folder.root)

    private fun write(path: String, text: String) {
        val file = File(folder.root, path)
        file.parentFile?.mkdirs()
        file.writeText(text)
    }

    @Test
    fun statReportsSyntheticModesSizesAndStableInodes() {
        write("dir/file.txt", "hello")
        val files = files()

        val root = files.stat("")
        assertEquals(0, root.errno)
        assertEquals(0x4000 or 0x1FF, root.value!!.mode)
        assertEquals(1L, root.value.ino)

        val file = files.stat("dir/file.txt")
        assertEquals(0, file.errno)
        assertEquals(0x8000 or 0x1B6, file.value!!.mode)
        assertEquals(5L, file.value.size)
        assertNotEquals(0L, file.value.ino)
        assertEquals(file.value.ino, files.stat("dir/file.txt").value!!.ino)
        assertNotEquals(file.value.ino, files.stat("dir").value!!.ino)

        File(folder.root, "dir/file.txt").setExecutable(true, false)
        assertEquals(0x8000 or 0x1B6 or 0x49, files.stat("dir/file.txt").value!!.mode)

        assertEquals(StorageFiles.ENOENT, files.stat("missing").errno)
        assertEquals(StorageFiles.ENOTDIR, files.stat("dir/file.txt/child").errno)
    }

    @Test
    fun listIsSortedAndLstatLikeForSymlinks() {
        write("b.txt", "bb")
        write("a.txt", "a")
        File(folder.root, "sub").mkdir()
        Files.createSymbolicLink(
            File(folder.root, "link").toPath(), File("a.txt").toPath(),
        )
        val files = files()

        val entries = files.list("").value!!
        assertEquals(listOf("a.txt", "b.txt", "link", "sub"), entries.map { it.name })
        val link = entries.first { it.name == "link" }
        assertEquals(0xA000 or 0x1FF, link.mode)
        assertEquals(5L, link.size) // length of "a.txt"
        assertEquals(0x4000 or 0x1FF, entries.first { it.name == "sub" }.mode)
        // stat follows the link to the file.
        assertEquals(0x8000 or 0x1B6, files.stat("link").value!!.mode)

        assertEquals(StorageFiles.ENOTDIR, files.list("a.txt").errno)
        assertEquals(StorageFiles.ENOENT, files.list("missing").errno)
    }

    @Test
    fun openReadWriteTruncateAndRelease() {
        val files = files()
        val opened = files.open("new.txt", StorageFiles.O_CREAT or 2, 0x1A4)
        assertEquals(0, opened.errno)
        val handle = opened.value!!.handle
        assertEquals(0L, opened.value.attr.size)

        assertEquals(5, files.write(handle, 0, "hello".toByteArray()).value)
        assertEquals(5, files.write(handle, 5, "world".toByteArray()).value)
        assertArrayEquals("helloworld".toByteArray(), files.read(handle, 0, 100).value)
        assertArrayEquals("wor".toByteArray(), files.read(handle, 5, 3).value)
        assertEquals(0, files.read(handle, 100, 10).value!!.size)
        assertEquals(0, files.flush(handle))
        assertEquals(0, files.fsync(handle, datasync = true))

        assertEquals(0, files.truncate(handle, 5))
        assertEquals(5L, files.stat("new.txt").value!!.size)
        assertEquals(0, files.truncate("new.txt", 2))
        assertArrayEquals("he".toByteArray(), files.read(handle, 0, 10).value)

        assertEquals(0, files.release(handle))
        assertEquals(StorageFiles.EBADF, files.read(handle, 0, 1).errno)
        assertEquals(StorageFiles.EBADF, files.release(handle))
    }

    @Test
    fun openFlagsCreateExclusiveTruncateDirectoryAndMissing() {
        write("exists.txt", "data")
        File(folder.root, "dir").mkdir()
        val files = files()

        assertEquals(StorageFiles.ENOENT, files.open("missing.txt", 0, 0).errno)
        assertEquals(
            StorageFiles.EEXIST,
            files.open("exists.txt", StorageFiles.O_CREAT or StorageFiles.O_EXCL or 2, 0x1A4).errno,
        )
        assertEquals(StorageFiles.EISDIR, files.open("dir", 0, 0).errno)
        assertEquals(StorageFiles.EISDIR, files.open("", 0, 0).errno)
        assertEquals(
            StorageFiles.ENOTDIR,
            files.open("exists.txt", StorageFiles.O_DIRECTORY, 0).errno,
        )
        assertEquals(StorageFiles.EINVAL, files.open("exists.txt", 3, 0).errno)

        val truncated = files.open("exists.txt", StorageFiles.O_TRUNC or 1, 0)
        assertEquals(0, truncated.errno)
        assertEquals(0L, truncated.value!!.attr.size)
        files.release(truncated.value.handle)
    }

    @Test
    fun handleAccessModeAndAppendAreEnforced() {
        write("file.txt", "abc")
        val files = files()

        val readOnly = files.open("file.txt", 0, 0).value!!.handle
        assertEquals(StorageFiles.EBADF, files.write(readOnly, 0, "x".toByteArray()).errno)
        assertEquals(StorageFiles.EBADF, files.truncate(readOnly, 0))
        files.release(readOnly)

        val writeOnly = files.open("file.txt", 1, 0).value!!.handle
        assertEquals(StorageFiles.EBADF, files.read(writeOnly, 0, 1).errno)
        files.release(writeOnly)

        val append = files.open("file.txt", StorageFiles.O_APPEND or 1, 0).value!!.handle
        // The offset is ignored under O_APPEND: this lands at the end, not at 0.
        assertEquals(1, files.write(append, 0, "d".toByteArray()).value)
        files.release(append)
        assertEquals("abcd", File(folder.root, "file.txt").readText())
    }

    @Test
    fun mkdirRmdirUnlinkErrnos() {
        val files = files()
        assertEquals(0, files.mkdir("dir", 0x1ED))
        assertEquals(StorageFiles.EEXIST, files.mkdir("dir", 0x1ED))
        assertEquals(StorageFiles.EEXIST, files.mkdir("", 0x1ED))
        assertEquals(StorageFiles.ENOENT, files.mkdir("missing/child", 0x1ED))
        write("dir/file.txt", "x")
        assertEquals(StorageFiles.ENOTDIR, files.mkdir("dir/file.txt/child", 0x1ED))
        assertEquals(StorageFiles.ENOTEMPTY, files.rmdir("dir"))
        assertEquals(StorageFiles.EISDIR, files.unlink("dir"))
        assertEquals(StorageFiles.ENOTDIR, files.rmdir("dir/file.txt"))
        assertEquals(0, files.unlink("dir/file.txt"))
        assertEquals(StorageFiles.ENOENT, files.unlink("dir/file.txt"))
        assertEquals(0, files.rmdir("dir"))
        assertEquals(StorageFiles.EINVAL, files.rmdir(""))
    }

    @Test
    fun renameReplaceNoReplaceExchangeAndTypeClashes() {
        write("old.txt", "old")
        write("new.txt", "new")
        File(folder.root, "dir").mkdir()
        write("dir/child.txt", "child")
        File(folder.root, "empty").mkdir()
        val files = files()

        assertEquals(StorageFiles.EEXIST, files.rename("old.txt", "new.txt", 1))
        assertEquals(StorageFiles.EINVAL, files.rename("old.txt", "new.txt", 2))
        assertEquals(StorageFiles.ENOENT, files.rename("missing", "x", 0))
        assertEquals(StorageFiles.EISDIR, files.rename("old.txt", "empty", 0))
        assertEquals(StorageFiles.ENOTDIR, files.rename("empty", "old.txt", 0))
        assertEquals(StorageFiles.ENOTEMPTY, files.rename("empty", "dir", 0))
        assertEquals(StorageFiles.EINVAL, files.rename("dir", "dir/inside", 0))
        assertEquals(0, files.rename("old.txt", "old.txt", 0))

        // A file replaces a file; a directory replaces an empty directory.
        assertEquals(0, files.rename("old.txt", "new.txt", 0))
        assertEquals("old", File(folder.root, "new.txt").readText())
        assertEquals(StorageFiles.ENOENT, files.stat("old.txt").errno)
        assertEquals(0, files.rename("dir", "empty", 0))
        assertEquals("child", File(folder.root, "empty/child.txt").readText())
        assertEquals(0, files.rename("new.txt", "moved.txt", 1))
    }

    @Test
    fun accessChmodAndUtimens() {
        write("file.txt", "x")
        val files = files()

        assertEquals(0, files.access("file.txt", 0))
        assertEquals(0, files.access("file.txt", 4 or 2))
        assertEquals(StorageFiles.ENOENT, files.access("missing", 0))
        File(folder.root, "file.txt").setExecutable(false, false)
        // Synthetic modes: the guest kernel checks them; host canExecute on emulated
        // storage is unreliable and must not manufacture EACCES here.
        assertEquals(0, files.access("file.txt", 1))
        assertEquals(StorageFiles.EINVAL, files.access("file.txt", 8))

        assertEquals(0, files.chmod("file.txt", 0x1ED))
        assertEquals(StorageFiles.ENOENT, files.chmod("missing", 0x1ED))

        val stamp = 1_600_000_000_000L
        assertEquals(0, files.utimens("file.txt", -1, stamp))
        assertEquals(stamp, files.stat("file.txt").value!!.mtimeMs)
        assertEquals(0, files.utimens("file.txt", -2, -1))
        assertEquals(stamp, files.stat("file.txt").value!!.mtimeMs)
        assertEquals(0, files.utimens("file.txt", -1, -2))
        assertTrue(files.stat("file.txt").value!!.mtimeMs > stamp)
        assertEquals(StorageFiles.EINVAL, files.utimens("file.txt", -3, -1))
        assertEquals(StorageFiles.ENOENT, files.utimens("missing", -1, stamp))
    }

    @Test
    fun symlinkAndReadlink() {
        write("target.txt", "data")
        val files = files()

        assertEquals(0, files.symlink("target.txt", "link"))
        assertEquals("target.txt", files.readlink("link").value)
        assertEquals(StorageFiles.EEXIST, files.symlink("target.txt", "link"))
        assertEquals(StorageFiles.EINVAL, files.readlink("target.txt").errno)
        assertEquals(StorageFiles.ENOENT, files.readlink("missing").errno)
        // Opening through the link reads the target; unlink removes the link itself.
        val handle = files.open("link", 0, 0).value!!.handle
        assertArrayEquals("data".toByteArray(), files.read(handle, 0, 10).value)
        files.release(handle)
        assertEquals(0, files.unlink("link"))
        assertTrue(File(folder.root, "target.txt").exists())
    }

    @Test
    fun pathEscapesAreRejected() {
        val outside = folder.newFolder("outside")
        File(outside, "secret.txt").writeText("secret")
        val root = folder.newFolder("root")
        File(root, "inside.txt").writeText("inside")
        Files.createSymbolicLink(File(root, "escape").toPath(), outside.toPath())
        Files.createSymbolicLink(
            File(root, "escape-file").toPath(), File(outside, "secret.txt").toPath(),
        )
        val files = StorageFiles(root)

        // Wire-shape escapes.
        assertEquals(StorageFiles.EINVAL, files.stat("../outside/secret.txt").errno)
        assertEquals(StorageFiles.EINVAL, files.stat("/etc/passwd").errno)
        assertEquals(StorageFiles.EINVAL, files.stat("a//b").errno)
        assertEquals(StorageFiles.EINVAL, files.stat("a/./b").errno)
        assertEquals(StorageFiles.EINVAL, files.unlink(".."))

        // Symlinks pointing out: following them is refused, the link itself is visible.
        assertEquals(StorageFiles.EACCES, files.stat("escape/secret.txt").errno)
        assertEquals(StorageFiles.EACCES, files.stat("escape-file").errno)
        assertEquals(StorageFiles.EACCES, files.open("escape-file", 0, 0).errno)
        assertEquals(StorageFiles.EACCES, files.list("escape").errno)
        assertEquals(StorageFiles.EACCES, files.mkdir("escape/new", 0x1ED))
        assertEquals(StorageFiles.EACCES, files.rename("inside.txt", "escape/moved.txt", 0))
        val entries = files.list("").value!!
        assertEquals(0xA000 or 0x1FF, entries.first { it.name == "escape" }.mode)
        assertEquals(outside.absolutePath, files.readlink("escape").value)
        assertEquals(0, files.unlink("escape-file"))
        assertEquals("secret", File(outside, "secret.txt").readText())
        assertEquals(0, files.stat("inside.txt").errno)
    }

    @Test
    fun rootReachedThroughAnAliasStillContainsItsChildren() {
        // Android canonical paths for the storage root and its children are not always
        // prefix-consistent (bind mounts / emulated-storage aliases). Containment must
        // recognise the root by identity, not only by canonical string prefix, while a
        // symlink escaping the root stays refused (covered above).
        val real = folder.newFolder("real")
        File(real, "Download").mkdir()
        File(real, "Download/a.txt").writeText("a")
        val alias = File(folder.root, "alias")
        Files.createSymbolicLink(alias.toPath(), real.toPath())
        val files = StorageFiles(alias)
        assertEquals(0, files.stat("Download").errno)
        assertEquals(0, files.list("").errno)
        assertEquals(StorageFiles.EEXIST, files.mkdir("Download", 0x1ED))
        assertEquals(0, files.mkdir("Pictures", 0x1ED))
    }

    @Test
    fun symlinkStayingInsideRootIsFollowed() {
        // Lexical containment walk: a link whose target is inside the root (relative
        // or absolute) is followed; only escapes are refused.
        val root = folder.newFolder("root2")
        File(root, "Download").mkdir()
        File(root, "Download/a.txt").writeText("a")
        Files.createSymbolicLink(File(root, "rel").toPath(), File("Download").toPath())
        Files.createSymbolicLink(
            File(root, "abs").toPath(), File(root, "Download").toPath(),
        )
        val files = StorageFiles(root)
        assertEquals(0, files.stat("rel/a.txt").errno)
        assertEquals(0, files.stat("abs/a.txt").errno)
        assertEquals(0, files.list("rel").errno)
        assertEquals(StorageFiles.EEXIST, files.mkdir("Download", 0x1ED))
    }

    @Test
    fun danglingSymlinkOpenCreatesTargetAndLoopIsEloop() {
        val files = files()
        Files.createSymbolicLink(
            File(folder.root, "dangling").toPath(), File("created.txt").toPath(),
        )
        assertEquals(StorageFiles.ENOENT, files.stat("dangling").errno)
        assertEquals(StorageFiles.ENOENT, files.open("dangling", 0, 0).errno)
        val opened = files.open("dangling", StorageFiles.O_CREAT or 2, 0x1A4)
        assertEquals(0, opened.errno)
        assertEquals(2, files.write(opened.value!!.handle, 0, "hi".toByteArray()).value)
        files.release(opened.value.handle)
        assertEquals("hi", File(folder.root, "created.txt").readText())

        Files.createSymbolicLink(File(folder.root, "loop").toPath(), File("loop").toPath())
        assertEquals(StorageFiles.ELOOP, files.stat("loop").errno)
        assertEquals(StorageFiles.ELOOP, files.open("loop", StorageFiles.O_CREAT or 2, 0x1A4).errno)
    }

    @Test
    fun closeAllReleasesEveryHandle() {
        write("file.txt", "x")
        val files = files()
        val first = files.open("file.txt", 2, 0).value!!.handle
        val second = files.open("file.txt", 0, 0).value!!.handle
        files.closeAll()
        assertEquals(StorageFiles.EBADF, files.read(first, 0, 1).errno)
        assertEquals(StorageFiles.EBADF, files.read(second, 0, 1).errno)
    }

    @Test
    fun usabilityProbeNeedsAWritableDirectory() {
        // The grant-given-while-running state: permission reports granted but
        // direct access still fails, which the probe must detect so setup can
        // ask for an app restart instead of mounting a broken /sdcard.
        assertTrue(StorageBridge.probeUsable(folder.root))
        assertEquals(0, folder.root.list()!!.size) // the probe file is removed
        assertEquals(false, StorageBridge.probeUsable(File(folder.root, "missing")))
        write("plain.txt", "x")
        assertEquals(false, StorageBridge.probeUsable(File(folder.root, "plain.txt")))
    }
}
