package online.eagleeye.holdagent

import android.content.Context
import android.net.Uri
import java.security.MessageDigest

/** SHA-256 only. Android has no built-in ClamAV/YARA engine; file bytes stay local unless upload is allowed. */
object FileHasher {
    fun sha256(context: Context, uri: Uri): Pair<String, Long> {
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        context.contentResolver.openInputStream(uri)?.use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > 100L * 1024 * 1024) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) } to total
    }
}
