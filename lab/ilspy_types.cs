// LAB ONLY (rx-21, in the VM): what ILSpy's decompiler writes for each type (attributes and events), for lab/oracle_attributes.py. One JSON line per type.
using System; using System.IO; using System.Text.Json; using System.Reflection.Metadata;
using ICSharpCode.Decompiler; using ICSharpCode.Decompiler.CSharp; using ICSharpCode.Decompiler.Metadata; using ICSharpCode.Decompiler.TypeSystem;
foreach (string path in args) {
    PEFile file = new PEFile(path);
    UniversalAssemblyResolver where = new UniversalAssemblyResolver(path, false, file.DetectTargetFrameworkId());
    CSharpDecompiler all = new CSharpDecompiler(file, where, new DecompilerSettings(LanguageVersion.Latest) { ThrowOnAssemblyResolveErrors = false, ShowXmlDocumentation = false, UsingDeclarations = false, AlwaysUseBraces = true });
    {   // rx-26: the attributes of the assembly and the module, as one row named <assembly>
        string text, error = null;
        try { text = all.DecompileModuleAndAssemblyAttributesToString(); } catch (Exception e) { text = ""; error = e.GetType().Name + ": " + e.Message; }
        Console.WriteLine(JsonSerializer.Serialize(new { file = Path.GetFileName(path), token = 0, name = "<assembly>", text, error }));
    }
    foreach (TypeDefinitionHandle h in file.Metadata.TypeDefinitions) {
        TypeDefinition t = file.Metadata.GetTypeDefinition(h);
        if (!t.GetDeclaringType().IsNil) continue;                  // inner types come with their outer type
        string name = file.Metadata.GetString(t.Name), space = file.Metadata.GetString(t.Namespace), text, error = null;
        if (name == "<Module>") continue;
        try { text = all.DecompileTypeAsString(new FullTypeName(space == "" ? name : space + "." + name)); } catch (Exception e) { text = ""; error = e.GetType().Name + ": " + e.Message; }
        Console.WriteLine(JsonSerializer.Serialize(new { file = Path.GetFileName(path), token = System.Reflection.Metadata.Ecma335.MetadataTokens.GetToken(h), name = space == "" ? name : space + "." + name, text, error }));
    }
}
