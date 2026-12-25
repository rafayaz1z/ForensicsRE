// LAB ONLY (re-18, in the VM): what ILSpy's own decompiler library makes of each method, for lab/oracle_ilspy.py. Output: one JSON line per method.
using System; using System.IO; using System.Linq; using System.Reflection.Metadata; using System.Text.Json;
using ICSharpCode.Decompiler; using ICSharpCode.Decompiler.CSharp; using ICSharpCode.Decompiler.Metadata;
foreach (string path in args) {
    PEFile file = new PEFile(path);
    UniversalAssemblyResolver where = new UniversalAssemblyResolver(path, false, file.DetectTargetFrameworkId());
    foreach (string d in (Environment.GetEnvironmentVariable("REFS") ?? "").Split(':')) if (d != "") where.AddSearchDirectory(d);
    bool undo = Environment.GetEnvironmentVariable("UNDO") == "1";      // rx-08: lambdas, iterators, async and local functions as in the source
    CSharpDecompiler all = new CSharpDecompiler(file, where, new DecompilerSettings(LanguageVersion.CSharp1) { ThrowOnAssemblyResolveErrors = false, ShowXmlDocumentation = false, UsingDeclarations = false, AlwaysUseBraces = true,
        AnonymousMethods = undo, UseLambdaSyntax = undo, LocalFunctions = undo, YieldReturn = undo, AsyncAwait = undo, AwaitInCatchFinally = undo });
    foreach (MethodDefinitionHandle h in file.Metadata.MethodDefinitions) {
        if (file.Metadata.GetMethodDefinition(h).RelativeVirtualAddress == 0) continue;
        int token = System.Reflection.Metadata.Ecma335.MetadataTokens.GetToken(h); string text, error = null;
        try { text = all.DecompileAsString(h); } catch (Exception e) { text = ""; error = e.GetType().Name + ": " + e.Message; }
        Console.WriteLine(JsonSerializer.Serialize(new { file = Path.GetFileName(path), token, text, error }));
    }
}
