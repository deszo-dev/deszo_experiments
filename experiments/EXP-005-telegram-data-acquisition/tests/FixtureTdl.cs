// Tiny offline CLI fixture. The test compiles it only inside its temporary directory.
using System;
using System.IO;

class FixtureTdl {
    static int Main(string[] args) {
        var root = Environment.GetEnvironmentVariable("TG_DATA_DIR");
        if (String.IsNullOrEmpty(root)) return 10;
        var storage = args[Array.IndexOf(args, "--storage")+1];
        var ns = args[Array.IndexOf(args, "--ns")+1];
        var expected = ns == "browser-ui" ? "browser" : ns == "default" ? "bulk" : "cli";
        if (storage != "type=bolt,path="+Path.Combine(root,"sessions",expected)) return 11;
        if (Array.IndexOf(args, "ls") >= 0) {
            Console.WriteLine("[{\"id\":77,\"visible_name\":\"Example\",\"username\":\"example00\",\"type\":\"channel\"}]");
            return 0;
        }
        if (Array.IndexOf(args,"export") < 0 || Array.IndexOf(args,"--all") < 0 ||
            Array.IndexOf(args,"--with-content") < 0) return 12;
        var output = Path.GetFullPath(args[Array.IndexOf(args,"--output")+1]);
        if (!output.StartsWith(Path.Combine(root,"tg_chats") + Path.DirectorySeparatorChar)) return 13;
        File.WriteAllText(output,"{\"id\":77,\"messages\":[{\"id\":2,\"text\":\"new\"},{\"id\":1,\"text\":\"edited\"}]}");
        return 0;
    }
}
