import java.security.MessageDigest;

public class Job {
    public void run(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
    public String hash(String s) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new String(md.digest(s.getBytes()));
    }
    public void debug() {
        System.out.println("job done");
    }
}
