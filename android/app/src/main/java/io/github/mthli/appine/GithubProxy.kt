package io.github.mthli.appine

import android.content.Context
import androidx.core.content.edit
import androidx.core.net.toUri

/** GitHub download proxy settings for rootfs URLs; Debian rootfs currently has a GitHub-only source. */
internal object GithubProxy {
    const val MODE_DIRECT = "direct"
    const val MODE_GH_PROXY = "gh_proxy"
    const val MODE_CUSTOM = "custom"
    const val GH_PROXY = "https://gh-proxy.com/"

    private const val PREFS = "rootfs"
    private const val KEY_MODE = "github_proxy_mode"
    private const val KEY_CUSTOM = "github_proxy_custom"

    fun mode(context: Context): String =
        prefs(context).getString(KEY_MODE, MODE_DIRECT) ?: MODE_DIRECT

    fun custom(context: Context): String =
        prefs(context).getString(KEY_CUSTOM, "") ?: ""

    fun setMode(context: Context, mode: String) {
        prefs(context).edit { putString(KEY_MODE, mode) }
    }

    fun setCustom(context: Context, value: String) {
        prefs(context).edit {
            putString(KEY_CUSTOM, normalize(value))
            putString(KEY_MODE, MODE_CUSTOM)
        }
    }

    /** Proxy URL followed by the direct URL, so a failed proxy can fall back to GitHub. */
    fun urls(context: Context, original: String): List<String> {
        if (!isGithub(original)) return listOf(original)
        val proxied = rewrite(context, original)
        return if (proxied == original) listOf(original) else listOf(proxied, original)
    }

    fun rewrite(context: Context, original: String): String {
        if (!isGithub(original)) return original
        return when (mode(context)) {
            MODE_GH_PROXY -> GH_PROXY + original
            MODE_CUSTOM -> {
                val prefix = custom(context)
                if (!isValidCustom(prefix)) original else {
                    if (prefix.contains("%s")) {
                        try {
                            String.format(prefix, original)
                        } catch (_: RuntimeException) {
                            original
                        }
                    } else {
                        normalize(prefix) + original
                    }
                }
            }
            else -> original
        }
    }

    fun isValidCustom(value: String): Boolean =
        value.trim().startsWith("https://") && value.trim().length > "https://".length

    private fun normalize(value: String): String {
        val trimmed = value.trim()
        return if (trimmed.contains("%s")) trimmed else trimmed.trimEnd('/') + "/"
    }

    private fun isGithub(url: String): Boolean {
        val host = url.toUri().host?.lowercase() ?: return false
        return host == "github.com" ||
            host == "raw.githubusercontent.com" ||
            host == "objects.githubusercontent.com" ||
            host.endsWith(".githubusercontent.com")
    }

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
