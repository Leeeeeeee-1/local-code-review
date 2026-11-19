using System;
using System.Security.Cryptography;

public class Util {
    public string Hash(string s) {
        return MD5.Create().ToString();
    }
    public void Run(string args) {
        System.Diagnostics.Process.Start("tool " + args);
    }
}
