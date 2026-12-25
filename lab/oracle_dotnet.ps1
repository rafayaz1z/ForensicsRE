# Lab answer key for the .NET code listing: the same files read by .NET's own System.Reflection.Metadata and
# System.Reflection.Emit.OpCodes. Files are opened for reading only; no listed program is loaded or run.
# Usage: powershell -NoProfile -File lab\oracle_dotnet.ps1 -List FILE -OutDir FOLDER
param([string]$List, [string]$OutDir, [string]$Tools = "D:\dotnet\sdk\8.0.428\Sdks\Microsoft.NET.Sdk\tools\net472")
$ErrorActionPreference = "Stop"
Add-Type -TypeDefinition @'
using System; using System.Linq; using System.Reflection;
public static class SameName { public static void On() { AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {
  string n = new AssemblyName(e.Name).Name; return AppDomain.CurrentDomain.GetAssemblies().FirstOrDefault(x => x.GetName().Name == n); }; } }
'@
[SameName]::On()      # the libraries ask for slightly different versions of each other: use the loaded one
Get-ChildItem $Tools -Filter System.*.dll | ForEach-Object { [void][Reflection.Assembly]::LoadFrom($_.FullName) }
$code = @'
using System; using System.Collections.Generic; using System.Collections.Immutable; using System.IO; using System.Linq; using System.Text;
using System.Reflection; using System.Reflection.Emit; using System.Reflection.Metadata; using System.Reflection.Metadata.Ecma335; using System.Reflection.PortableExecutable;
public class Ctx { public TypeDefinitionHandle T; public MethodDefinitionHandle M; public bool HasT, HasM; }
public class Prov : ISignatureTypeProvider<string, Ctx> {
  MetadataReader r; public Prov(MetadataReader r) { this.r = r; }
  public string GetPrimitiveType(PrimitiveTypeCode c) { switch (c) {
    case PrimitiveTypeCode.Void: return "void"; case PrimitiveTypeCode.Boolean: return "bool"; case PrimitiveTypeCode.Char: return "char";
    case PrimitiveTypeCode.SByte: return "sbyte"; case PrimitiveTypeCode.Byte: return "byte"; case PrimitiveTypeCode.Int16: return "short";
    case PrimitiveTypeCode.UInt16: return "ushort"; case PrimitiveTypeCode.Int32: return "int"; case PrimitiveTypeCode.UInt32: return "uint";
    case PrimitiveTypeCode.Int64: return "long"; case PrimitiveTypeCode.UInt64: return "ulong"; case PrimitiveTypeCode.Single: return "float";
    case PrimitiveTypeCode.Double: return "double"; case PrimitiveTypeCode.String: return "string"; case PrimitiveTypeCode.TypedReference: return "typedref";
    case PrimitiveTypeCode.IntPtr: return "nint"; case PrimitiveTypeCode.UIntPtr: return "nuint"; case PrimitiveTypeCode.Object: return "object"; } return "?"; }
  public string GetTypeFromDefinition(MetadataReader x, TypeDefinitionHandle h, byte k) { var d = r.GetTypeDefinition(h); string n = Full(d.Namespace, d.Name);
    var o = d.GetDeclaringType(); return o.IsNil ? n : GetTypeFromDefinition(r, o, 0) + "/" + n; }
  public string GetTypeFromReference(MetadataReader x, TypeReferenceHandle h, byte k) { var d = r.GetTypeReference(h); string n = Full(d.Namespace, d.Name);
    return !d.ResolutionScope.IsNil && d.ResolutionScope.Kind == HandleKind.TypeReference ? GetTypeFromReference(r, (TypeReferenceHandle)d.ResolutionScope, 0) + "/" + n : n; }
  string Full(StringHandle s, StringHandle n) { string a = r.GetString(s), b = r.GetString(n); return a.Length > 0 ? a + "." + b : b; }
  public string GetTypeFromSpecification(MetadataReader x, Ctx c, TypeSpecificationHandle h, byte k) { return r.GetTypeSpecification(h).DecodeSignature(this, c); }
  public string GetSZArrayType(string e) { return e + "[]"; } public string GetPointerType(string e) { return e + "*"; } public string GetByReferenceType(string e) { return e + "&"; }
  public string GetArrayType(string e, ArrayShape s) { return e + "[" + new string(',', s.Rank - 1) + "]"; }
  public string GetGenericInstantiation(string g, ImmutableArray<string> a) { return g + "<" + string.Join(", ", a) + ">"; }
  public string GetModifiedType(string m, string u, bool q) { return u; } public string GetPinnedType(string e) { return e; }
  public string GetFunctionPointerType(MethodSignature<string> s) { return "method " + s.ReturnType + " *(" + Params(s) + ")"; }
  string G(GenericParameterHandleCollection a, int i, string sign) { return i < a.Count ? r.GetString(r.GetGenericParameter(a[i]).Name) : sign + i; }
  public string GetGenericTypeParameter(Ctx c, int i) { string n = c.HasT ? G(r.GetTypeDefinition(c.T).GetGenericParameters(), i, "!") : "!" + i; return n == "" ? "!" + i : n; }
  public string GetGenericMethodParameter(Ctx c, int i) { string n = c.HasM ? G(r.GetMethodDefinition(c.M).GetGenericParameters(), i, "!!") : "!!" + i; return n == "" ? "!!" + i : n; }
  public string Params(MethodSignature<string> s) { var l = s.ParameterTypes.ToList(); if (s.RequiredParameterCount < l.Count) l.Insert(s.RequiredParameterCount, "..."); return string.Join(", ", l); }
}
public static class Dump {
  static Dictionary<int, OpCode> ops = new Dictionary<int, OpCode>();
  static string Esc(string s) { var b = new StringBuilder(); foreach (char c in s) { if (c < 0x20 || c > 0x7e || c == '\\') b.Append("\\u" + ((int)c).ToString("x4")); else b.Append(c); } return b.ToString(); }
  static string TypeName(MetadataReader r, Prov p, Ctx c, EntityHandle h) { switch (h.Kind) {
    case HandleKind.TypeDefinition: return p.GetTypeFromDefinition(r, (TypeDefinitionHandle)h, 0); case HandleKind.TypeReference: return p.GetTypeFromReference(r, (TypeReferenceHandle)h, 0);
    default: return p.GetTypeFromSpecification(r, c, (TypeSpecificationHandle)h, 0); } }
  static string Meth(Prov p, MethodSignature<string> s, string owner, string name) { return s.ReturnType + " " + owner + "::" + name + "(" + p.Params(s) + ")"; }
  static string Member(MetadataReader r, Prov p, Ctx c, EntityHandle h) {
    if (h.Kind == HandleKind.MethodSpecification) { var ms = r.GetMethodSpecification((MethodSpecificationHandle)h); string inner = Member(r, p, c, ms.Method); int i = inner.IndexOf('(');
      return inner.Substring(0, i) + "<" + string.Join(", ", ms.DecodeSignature(p, c)) + ">" + inner.Substring(i); }
    if (h.Kind == HandleKind.MethodDefinition) { var m = r.GetMethodDefinition((MethodDefinitionHandle)h); var k = new Ctx { HasT = true, T = m.GetDeclaringType(), HasM = true, M = (MethodDefinitionHandle)h };
      return Meth(p, m.DecodeSignature(p, k), p.GetTypeFromDefinition(r, m.GetDeclaringType(), 0), r.GetString(m.Name)); }
    if (h.Kind == HandleKind.FieldDefinition) { var f = r.GetFieldDefinition((FieldDefinitionHandle)h); var k = new Ctx { HasT = true, T = f.GetDeclaringType() };
      return f.DecodeSignature(p, k) + " " + p.GetTypeFromDefinition(r, f.GetDeclaringType(), 0) + "::" + r.GetString(f.Name); }
    if (h.Kind == HandleKind.MemberReference) { var m = r.GetMemberReference((MemberReferenceHandle)h); string owner; var e = new Ctx();
      if (m.Parent.Kind == HandleKind.ModuleReference) owner = r.GetString(r.GetModuleReference((ModuleReferenceHandle)m.Parent).Name);
      else if (m.Parent.Kind == HandleKind.MethodDefinition) owner = Member(r, p, c, m.Parent); else owner = TypeName(r, p, c, m.Parent);
      if (m.GetKind() == MemberReferenceKind.Field) return m.DecodeFieldSignature(p, e) + " " + owner + "::" + r.GetString(m.Name);
      return Meth(p, m.DecodeMethodSignature(p, e), owner, r.GetString(m.Name)); }
    return TypeName(r, p, c, h); }
  public static string File1(string path, string outp) {
    if (ops.Count == 0) foreach (var f in typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)) { var o = (OpCode)f.GetValue(null); if (o.OpCodeType != OpCodeType.Nternal) ops[o.Value & 0xffff] = o; }
    int methods = 0;
    using (var s = File.OpenRead(path)) using (var pe = new PEReader(s)) using (var w = new StreamWriter(outp, false, new UTF8Encoding(false))) {
      w.NewLine = "\n"; if (!pe.HasMetadata) return "no metadata"; var r = pe.GetMetadataReader(); var p = new Prov(r);
      foreach (var mh in r.MethodDefinitions) { methods++; var m = r.GetMethodDefinition(mh); var c = new Ctx { HasT = true, T = m.GetDeclaringType(), HasM = true, M = mh };
        w.WriteLine("M " + MetadataTokens.GetToken(mh).ToString("x8") + " " + Esc(Member(r, p, c, mh)));
        if (m.RelativeVirtualAddress == 0 || ((int)m.ImplAttributes & 3) != 0) continue;
        var body = pe.GetMethodBody(m.RelativeVirtualAddress); var b = body.GetILReader();
        while (b.RemainingBytes > 0) { int at = b.Offset; int v = b.ReadByte(); if (v == 0xfe) v = 0xfe00 | b.ReadByte(); var o = ops[v]; string a = "";
          switch (o.OperandType) { case OperandType.InlineNone: break;
            case OperandType.ShortInlineVar: a = b.ReadByte().ToString(); break; case OperandType.InlineVar: a = b.ReadUInt16().ToString(); break;
            case OperandType.ShortInlineI: a = o.Name == "ldc.i4.s" ? b.ReadSByte().ToString() : b.ReadByte().ToString(); break; case OperandType.InlineI: a = b.ReadInt32().ToString(); break;
            case OperandType.InlineI8: a = b.ReadInt64().ToString(); break; case OperandType.ShortInlineR: a = b.ReadUInt32().ToString("x8"); break; case OperandType.InlineR: a = b.ReadUInt64().ToString("x16"); break;
            case OperandType.ShortInlineBrTarget: { int d = b.ReadSByte(); a = (d + b.Offset).ToString(); break; } case OperandType.InlineBrTarget: { int d = b.ReadInt32(); a = (d + b.Offset).ToString(); break; }
            case OperandType.InlineSwitch: { int n = b.ReadInt32(); var t = new int[n]; for (int i = 0; i < n; i++) t[i] = b.ReadInt32(); a = string.Join(",", t.Select(x => (x + b.Offset).ToString())); break; }
            case OperandType.InlineString: { int t = b.ReadInt32(); a = t.ToString("x8") + " " + Esc(r.GetUserString(MetadataTokens.UserStringHandle(t & 0xffffff))); break; }
            case OperandType.InlineSig: { int t = b.ReadInt32(); var g = r.GetStandaloneSignature((StandaloneSignatureHandle)MetadataTokens.EntityHandle(t)).DecodeMethodSignature(p, c); a = t.ToString("x8") + " " + Esc(g.ReturnType + " (" + p.Params(g) + ")"); break; }
            default: { int t = b.ReadInt32(); a = t.ToString("x8") + " " + Esc(Member(r, p, c, MetadataTokens.EntityHandle(t))); break; } }
          w.WriteLine("I " + at + " " + o.Name + (a == "" ? "" : " " + a)); }
        foreach (var x in body.ExceptionRegions) w.WriteLine("E " + (int)x.Kind + " " + x.TryOffset + " " + x.TryLength + " " + x.HandlerOffset + " " + x.HandlerLength + (x.Kind == ExceptionRegionKind.Catch ? " " + Esc(TypeName(r, p, c, x.CatchType)) : x.Kind == ExceptionRegionKind.Filter ? " " + x.FilterOffset : "")); } }
    return methods + " methods"; }
}
'@
$refs = (Get-ChildItem $Tools -Filter System.*.dll | Where-Object Name -in "System.Reflection.Metadata.dll", "System.Collections.Immutable.dll").FullName
Add-Type -TypeDefinition $code -ReferencedAssemblies (@($refs) + @("netstandard", "System.Core"))
$i = 0
foreach ($f in [IO.File]::ReadAllLines($List)) {
    $out = Join-Path $OutDir ("{0:d3}.txt" -f $i); $i++
    try { $res = [Dump]::File1($f, $out) } catch { $res = "ERROR " + $_.Exception.InnerException.GetType().Name + ": " + $_.Exception.InnerException.Message }
    "$out`t$res`t$f"
}
