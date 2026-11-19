import java.security.MessageDigest

class Kt {
    fun run(cmd: String) {
        Runtime.getRuntime().exec(cmd)
    }
    fun hash(s: String): String {
        val md = MessageDigest.getInstance("MD5")
        return ""
    }
}
