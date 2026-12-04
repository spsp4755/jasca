using System.Reflection;
[assembly: AssemblyInformationalVersion("1.0.0")]
static class Setup { static void Main() { foreach (var n in Assembly.GetExecutingAssembly().GetManifestResourceNames()) System.Console.WriteLine(n); } }
