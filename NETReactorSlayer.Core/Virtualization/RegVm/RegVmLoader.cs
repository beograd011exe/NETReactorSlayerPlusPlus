using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System.IO;
using de4dot.blocks;
using NETReactorSlayer.Core.Helper;

namespace NETReactorSlayer.Core.Virtualization.RegVm
{
    /// <summary>
    ///     Dumps the NET Reactor 7.7.2 register-VM programs out of a loaded (unmodified) protected assembly.
    ///     The loader registers one VM context object per program id in a static GCHandle table of a runtime
    ///     type; after the type initializers have run, reflection can read every context: its encoded
    ///     instruction stream (<c>Struct14[]</c>) and its metadata tables (constants, call sites, targets,
    ///     jump tables, keys). Nothing here depends on the obfuscated names: types and fields are matched by
    ///     metadata shape (dnlib gives the declaration order, reflection reads the values by the same name).
    /// </summary>
    internal static class RegVmLoader
    {
        public static Dictionary<int, RegVmProgram> Load(ModuleDef module, Assembly assembly, Action<string> log)
        {
            var result = new Dictionary<int, RegVmProgram>();
            if (assembly == null)
                return result;

            var loadAssembly = TryLoadPatchedAssembly(module, assembly) ?? assembly;

            try
            {
                RuntimeHelpers.RunModuleConstructor(loadAssembly.ManifestModule.ModuleHandle);
            }
            catch
            {
                // a failing initializer does not prevent the VM types from being initialized below
            }

            foreach (var type in loadAssembly.GetTypes())
                try
                {
                    RuntimeHelpers.RunClassConstructor(type.TypeHandle);
                }
                catch
                {
                    // the VM loader lives in one type initializer; unrelated ones may legitimately throw
                }

            var runtimeTypes = new Dictionary<string, Type>();
            foreach (var type in loadAssembly.GetTypes())
                runtimeTypes[type.FullName] = type;

            foreach (var td in module.GetTypes())
            {
                var handleFields = td.Fields
                    .Where(f => f.IsStatic && IsIntPtrArray(f.FieldType))
                    .ToList();
                if (handleFields.Count == 0)
                    continue;
                if (!runtimeTypes.TryGetValue(td.FullName, out var runtimeType))
                    continue;

                foreach (var hf in handleFields)
                {
                    var fi = runtimeType.GetField(hf.Name,
                        BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
                    if (fi == null)
                        continue;
                    IntPtr[] table;
                    try
                    {
                        table = fi.GetValue(null) as IntPtr[];
                    }
                    catch
                    {
                        continue;
                    }

                    if (table == null)
                        continue;

                    for (var id = 0; id < table.Length; id++)
                    {
                        if (table[id] == IntPtr.Zero)
                            continue;
                        object context;
                        try
                        {
                            var handle = GCHandle.FromIntPtr(table[id]);
                            context = handle.IsAllocated ? handle.Target : null;
                        }
                        catch
                        {
                            continue;
                        }

                        if (context == null)
                            continue;
                        try
                        {
                            var program = Extract(module, id, context);
                            if (program != null)
                                result[id] = program;
                        }
                        catch (Exception ex)
                        {
                            log?.Invoke($"VM context {id} could not be dumped: {ex.Message}");
                        }
                    }
                }
            }

            return result;
        }

        private static Assembly TryLoadPatchedAssembly(ModuleDef module, Assembly assembly)
        {
            try
            {
                var path = assembly.Location;
                if (string.IsNullOrEmpty(path) || !File.Exists(path))
                    return null;
                var fresh = ModuleDefMD.Load(path, module.Context);
                var wipe = FindWipeMethod(fresh);
                if (wipe == null)
                    return null;
                var bytes = File.ReadAllBytes(path);
                var pe = new MyPeImage(bytes);
                PatchToRet(pe, bytes, wipe);
                foreach (var m in fresh.GetTypes().SelectMany(t => t.Methods).ToList())
                {
                    if (!m.HasBody || !m.Body.HasInstructions || m.RVA == 0)
                        continue;
                    if (m.IsStatic && DotNetUtils.GetCodeStrings(m).Any(x => x.Contains("is tampered")))
                    {
                        PatchToRet(pe, bytes, m);
                        continue;
                    }
                    if (m.Body.Instructions.Any(i => i.OpCode.Code is Code.Call or Code.Callvirt &&
                            i.Operand is IMethod im && im.Name.String is "VerifyHash" or "VerifyData" or "VerifySignature"))
                        PatchToTrue(pe, bytes, m);
                }

                return Assembly.Load(bytes);
            }
            catch
            {
                return null;
            }
        }

        private static uint MethodCodeOffset(MyPeImage pe, byte[] bytes, MethodDef m)
        {
            var off = pe.RvaToOffset((uint)m.RVA);
            var b = bytes[off];
            if ((b & 3) == 2)
                return off + 1;
            var headerSize = (uint)((BitConverter.ToUInt16(bytes, (int)off) >> 12) * 4);
            return off + headerSize;
        }

        private static void PatchToRet(MyPeImage pe, byte[] bytes, MethodDef m)
        {
            bytes[MethodCodeOffset(pe, bytes, m)] = 0x2A;
        }

        private static void PatchToTrue(MyPeImage pe, byte[] bytes, MethodDef m)
        {
            var o = MethodCodeOffset(pe, bytes, m);
            bytes[o] = 0x17; // ldc.i4.1
            if (m.MethodSig != null && m.MethodSig.RetType.ElementType == ElementType.I8)
            {
                bytes[o + 1] = 0x6A; // conv.i8
                bytes[o + 2] = 0x2A; // ret
            }
            else
            {
                bytes[o + 1] = 0x2A;
            }
        }

        private static MethodDef FindWipeMethod(ModuleDef module)
        {
            foreach (var type in module.GetTypes())
            foreach (var m in type.Methods)
            {
                if (!m.HasBody || m.IsStatic || m.MethodSig == null ||
                    m.MethodSig.Params.Count != 0 || m.MethodSig.RetType.ElementType != ElementType.Void)
                    continue;
                var hasPlainArray = false;
                var hasExchange = false;
                foreach (var ins in m.Body.Instructions)
                {
                    if (ins.OpCode.Name == "newarr" && ins.Operand is ITypeDefOrRef tdr)
                    {
                        var etd = tdr as TypeDef ?? tdr.ResolveTypeDef();
                        if (etd != null && etd.IsValueType && IsPlainStruct(etd))
                            hasPlainArray = true;
                    }
                    else if (ins.OpCode.Name == "call" && ins.Operand is IMethod im &&
                             im.Name == "Exchange" && im.DeclaringType != null &&
                             im.DeclaringType.Name == "Interlocked")
                        hasExchange = true;
                }

                if (hasPlainArray && hasExchange)
                    return m;
            }

            return null;
        }

        private static RegVmProgram Extract(ModuleDef module, int id, object context)
        {
            var runtimeType = context.GetType();
            TypeDef td = null;
            foreach (var t in module.GetTypes())
                if (t.FullName == runtimeType.FullName)
                {
                    td = t;
                    break;
                }

            if (td == null)
                return null;

            FieldDef struct14Field = null, uintField = null, ulongField = null, int8Field = null, boolField = null;
            FieldDef plainField = null;
            FieldDef class16Field = null, class17Field = null, class27Field = null, class41Field = null;
            FieldDef jaggedField = null;
            FieldDef frameArrayField = null, exceptionTableField = null;
            TypeDef frameType = null, exceptionTableType = null;
            var intFields = new List<FieldDef>();
            var intArrays = new List<FieldDef>();
            var enumArrays = new List<FieldDef>();
            var objArrays = new List<FieldDef>();
            TypeDef struct14Type = null, plainType = null, class16Type = null, class17Type = null, class27Type = null, class41Type = null;
            var sawUlong = false;

            foreach (var fd in td.Fields)
            {
                if (fd.IsStatic)
                    continue;
                var sig = fd.FieldType;
                if (sig is SZArraySig arr)
                {
                    var elem = arr.Next;
                    if (elem.ElementType == ElementType.I4)
                    {
                        intArrays.Add(fd);
                        continue;
                    }

                    if (elem.ElementType == ElementType.Object)
                    {
                        objArrays.Add(fd);
                        continue;
                    }

                    if (elem.ElementType == ElementType.SZArray)
                    {
                        jaggedField = jaggedField ?? fd;
                        continue;
                    }

                    var etd = ResolveType(module, elem);
                    if (etd == null)
                        continue;
                    if (etd.IsEnum)
                    {
                        enumArrays.Add(fd);
                        continue;
                    }

                    if (etd.IsValueType)
                    {
                        if (struct14Field == null && IsStruct14(etd))
                        {
                            struct14Field = fd;
                            struct14Type = etd;
                        }
                        else if (plainField == null && IsPlainStruct(etd))
                        {
                            plainField = fd;
                            plainType = etd;
                        }

                        continue;
                    }

                    if (frameArrayField == null && IsExceptionFrameType(etd))
                    {
                        frameArrayField = fd;
                        frameType = etd;
                        continue;
                    }

                    if (class16Field == null && IsClass16(module, etd))
                    {
                        class16Field = fd;
                        class16Type = etd;
                    }
                    else if (class17Field == null && IsClass17(module, etd))
                    {
                        class17Field = fd;
                        class17Type = etd;
                    }
                    else if (class27Field == null && IsDelegateHolder(etd, 8))
                    {
                        class27Field = fd;
                        class27Type = etd;
                    }
                    else if (class41Field == null && IsDelegateHolder(etd, 5))
                    {
                        class41Field = fd;
                        class41Type = etd;
                    }

                    continue;
                }

                if (exceptionTableField == null && (sig is TypeDefOrRefSig || sig is ClassSig))
                {
                    var ctd = ResolveType(module, sig);
                    if (ctd != null && IsExceptionTableType(ctd))
                    {
                        exceptionTableField = fd;
                        exceptionTableType = ctd;
                        continue;
                    }
                }

                switch (sig.ElementType)
                {
                    case ElementType.U4: uintField = uintField ?? fd; break;
                    case ElementType.U8: ulongField = ulongField ?? fd; sawUlong = true; break;
                    case ElementType.I4:
                        if (sawUlong && int8Field == null) int8Field = fd;
                        else intFields.Add(fd);
                        break;
                    case ElementType.Boolean: boolField = boolField ?? fd; break;
                }
            }

            if (struct14Field == null || intFields.Count < 4)
                return null;

            FieldInfo F(FieldDef fd) => runtimeType.GetField(fd.Name,
                BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);

            var program = new RegVmProgram
            {
                Id = id,
                RegCount = (int)F(intFields[0]).GetValue(context),
                LongArgCount = (int)F(intFields[1]).GetValue(context),
                ObjCount = (int)F(intFields[2]).GetValue(context),
                ExceptionSlots = (int)F(intFields[3]).GetValue(context),
                Key0 = uintField != null ? (uint)F(uintField).GetValue(context) : 0u,
                Key64 = ulongField != null ? (ulong)F(ulongField).GetValue(context) : 0ul,
                Mask8 = int8Field != null ? (int)F(int8Field).GetValue(context) : 0
            };

            if (intArrays.Count > 0)
                program.LongArgRegs = (int[])F(intArrays[0]).GetValue(context) ?? new int[0];
            if (intArrays.Count > 1)
                program.ObjArgSlots = (int[])F(intArrays[1]).GetValue(context) ?? new int[0];
            if (intArrays.Count > 2)
                program.ByRefSlots = (int[])F(intArrays[2]).GetValue(context) ?? new int[0];
            if (enumArrays.Count > 0)
                program.ArgKinds = ToInts(F(enumArrays[0]).GetValue(context) as Array);
            if (objArrays.Count > 0)
                program.Constants = F(objArrays[0]).GetValue(context) as object[] ?? new object[0];
            if (jaggedField != null)
                program.JumpTables = F(jaggedField).GetValue(context) as int[][];

            // instruction stream (Struct14[]): fields in declaration order are byte,byte,ushort,int x4,long
            var s14 = F(struct14Field).GetValue(context) as Array;
            if (s14 == null)
                return null;
            var elemType = s14.GetType().GetElementType();
            var elemFields = struct14Type.Fields.Where(x => !x.IsStatic)
                .Select(x => elemType.GetField(x.Name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                .ToArray();
            if (elemFields.Any(x => x == null) || elemFields.Length < 8)
                return null;

            program.Insns = new RegVmInsn[s14.Length];
            for (var i = 0; i < s14.Length; i++)
            {
                var e = s14.GetValue(i);
                program.Insns[i] = new RegVmInsn
                {
                    Index = i,
                    EncOp = (byte)elemFields[0].GetValue(e),
                    EncKey = (byte)elemFields[1].GetValue(e),
                    EncSum = (ushort)elemFields[2].GetValue(e),
                    EncB = (int)elemFields[3].GetValue(e),
                    EncD = (int)elemFields[4].GetValue(e),
                    EncC = (int)elemFields[5].GetValue(e),
                    EncA = (int)elemFields[6].GetValue(e),
                    EncImm = (long)elemFields[7].GetValue(e)
                };
            }

            if (plainField != null && plainType != null)
            {
                var plainArr = F(plainField).GetValue(context) as Array;
                if (Environment.GetEnvironmentVariable("NE_DEBUG_VM") == "2")
                    Console.WriteLine($"  [plain] id={id} arr={(plainArr == null ? "null" : plainArr.Length.ToString())} enc={s14.Length} type={plainType.FullName}");
                if (plainArr != null && plainArr.Length == s14.Length)
                {
                    var pe = plainArr.GetType().GetElementType();
                    var pfields = plainType.Fields.Where(x => !x.IsStatic)
                        .Select(x => pe.GetField(x.Name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                        .ToArray();
                    if (pfields.All(x => x != null) && pfields.Length >= 6)
                    {
                        program.PlainInsns = new RegVmPlainInsn[plainArr.Length];
                        for (var i = 0; i < plainArr.Length; i++)
                        {
                            var e = plainArr.GetValue(i);
                            program.PlainInsns[i] = new RegVmPlainInsn
                            {
                                Op = Convert.ToInt32(pfields[0].GetValue(e)),
                                A = (int)pfields[1].GetValue(e),
                                B = (int)pfields[2].GetValue(e),
                                C = (int)pfields[3].GetValue(e),
                                D = (int)pfields[4].GetValue(e),
                                Imm = (long)pfields[5].GetValue(e)
                            };
                        }
                    }
                }
            }

            if (class16Field != null && class16Type != null)
                program.CallSites = ReadCallSites(module, context, F(class16Field), class16Type);
            if (class17Field != null && class17Type != null)
                program.Targets = ReadTargets(context, F(class17Field), class17Type);
            if (class27Field != null && class27Type != null)
                program.Callbacks = ReadCallbacks(context, F(class27Field), class27Type);
            if (class41Field != null && class41Type != null)
                program.Class41Callbacks = ReadCallbacks(context, F(class41Field), class41Type);
            if (objArrays.Count > 1)
                program.RuntimeObjects = F(objArrays[1]).GetValue(context) as object[] ?? new object[0];
            if (exceptionTableField != null && exceptionTableType != null)
                ReadExceptionTable(F(exceptionTableField).GetValue(context), exceptionTableType, program);

            return program;
        }

        private static void ReadExceptionTable(object table, TypeDef td, RegVmProgram program)
        {
            if (table == null)
                return;
            var fields = td.Fields.Where(x => !x.IsStatic).ToArray();
            var values = fields.Select(f => table.GetType()
                .GetField(f.Name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)?.GetValue(table)).ToArray();
            Array frames = null, regions = null, map = null;
            foreach (var v in values)
            {
                if (v is int k)
                {
                    program.ExceptionKind = k;
                    continue;
                }
                if (!(v is Array a))
                    continue;
                var et = a.GetType().GetElementType();
                if (et != null && et.IsArray)
                    regions = regions ?? a;
                else if (et != null && et.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic).Length >= 8)
                    frames = frames ?? a;
                else
                    map = map ?? a;
            }

            if (frames != null)
                program.ExceptionFrames = ReadExceptionFrames(frames);
            if (regions != null)
            {
                var result = new RegVmExceptionFrame[regions.Length][];
                for (var i = 0; i < regions.Length; i++)
                {
                    var inner = regions.GetValue(i) as Array;
                    result[i] = inner == null ? new RegVmExceptionFrame[0] : ReadExceptionFrames(inner);
                }
                program.ExceptionRegions = result;
            }
            if (map != null && map.Length > 0)
            {
                var et = map.GetType().GetElementType();
                var mf = et.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                    .OrderBy(x => x.MetadataToken).ToArray();
                if (mf.Length >= 3)
                {
                    var list = new List<RegVmRegion>();
                    foreach (var e in map)
                    {
                        if (e == null) continue;
                        var startPc = Convert.ToInt32(mf[0].GetValue(e));
                        var len = Convert.ToInt32(mf[1].GetValue(e));
                        var region = Convert.ToInt32(mf[2].GetValue(e));
                        list.Add(new RegVmRegion { Start = startPc, End = startPc + len, RegionIndex = region });
                    }
                    program.ExceptionRegionMap = list.ToArray();
                }
            }
        }

        private static RegVmExceptionFrame[] ReadExceptionFrames(Array arr)
        {
            if (arr == null)
                return new RegVmExceptionFrame[0];
            var elemType = arr.GetType().GetElementType();
            FieldInfo[] fields = null;
            if (elemType != null && !elemType.IsPrimitive && elemType != typeof(string))
                fields = elemType.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                    .OrderBy(x => x.MetadataToken).ToArray();
            var result = new RegVmExceptionFrame[arr.Length];
            for (var i = 0; i < arr.Length; i++)
            {
                var e = arr.GetValue(i);
                if (e == null) { result[i] = new RegVmExceptionFrame(); continue; }
                if (fields == null || fields.Length < 8)
                {
                    result[i] = new RegVmExceptionFrame { EncPc = Convert.ToInt32(e) };
                    continue;
                }
                result[i] = new RegVmExceptionFrame
                {
                    EncPc = Convert.ToInt32(fields[0].GetValue(e)),
                    HandlerKind = Convert.ToInt32(fields[1].GetValue(e)),
                    CatchKind = Convert.ToInt32(fields[2].GetValue(e)),
                    K0 = Convert.ToInt32(fields[3].GetValue(e)),
                    K1 = Convert.ToInt32(fields[4].GetValue(e)),
                    K2 = Convert.ToInt32(fields[5].GetValue(e)),
                    Slot = Convert.ToInt32(fields[6].GetValue(e)),
                    TypeSlot = Convert.ToInt32(fields[7].GetValue(e))
                };
            }

            return result;
        }

        private static RegVmCallback[] ReadCallbacks(object context, FieldInfo fi, TypeDef td)
        {
            var arr = fi.GetValue(context) as Array;
            if (arr == null)
                return new RegVmCallback[0];
            var elemType = arr.GetType().GetElementType();
            var fields = td.Fields.Where(x => !x.IsStatic)
                .Select(x => elemType.GetField(x.Name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                .ToArray();
            var result = new RegVmCallback[arr.Length];
            for (var i = 0; i < arr.Length; i++)
            {
                var e = arr.GetValue(i);
                if (e == null) { result[i] = null; continue; }
                RegVmCallback cb = null;
                for (var slot = 0; slot < fields.Length; slot++)
                {
                    if (fields[slot] == null)
                        continue;
                    if (fields[slot].GetValue(e) is Delegate del)
                    {
                        cb = new RegVmCallback { Slot = slot, Name = del.Method.Name };
                        break;
                    }
                }

                result[i] = cb;
            }

            return result;
        }

        private static RegVmCallSite[] ReadCallSites(ModuleDef module, object context, FieldInfo fi, TypeDef td)
        {
            var arr = fi.GetValue(context) as Array;
            if (arr == null)
                return new RegVmCallSite[0];
            var elemType = arr.GetType().GetElementType();
            var fields = td.Fields.Where(x => !x.IsStatic)
                .Select(x => elemType.GetField(x.Name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                .ToArray();
            if (fields.Any(x => x == null) || fields.Length < 4)
                return new RegVmCallSite[0];

            var sites = new RegVmCallSite[arr.Length];
            for (var i = 0; i < arr.Length; i++)
            {
                var e = arr.GetValue(i);
                if (e == null) { sites[i] = new RegVmCallSite { Args = new int[0] }; continue; }
                sites[i] = new RegVmCallSite
                {
                    Target = (int)fields[0].GetValue(e),
                    Dest = (int)fields[1].GetValue(e),
                    ObjSlot = (int)fields[2].GetValue(e),
                    Args = fields[3].GetValue(e) as int[] ?? new int[0],
                    TargetSlot = fields.Length >= 5 ? (int)fields[4].GetValue(e) : -1
                };
            }

            return sites;
        }

        private static RegVmTarget[] ReadTargets(object context, FieldInfo fi, TypeDef td)
        {
            var arr = fi.GetValue(context) as Array;
            if (arr == null)
                return new RegVmTarget[0];
            var elemType = arr.GetType().GetElementType();
            var fields = td.Fields.Where(x => !x.IsStatic)
                .Select(x => elemType.GetField(x.Name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                .ToArray();
            if (fields.Any(x => x == null) || fields.Length < 4)
                return new RegVmTarget[0];

            var targets = new RegVmTarget[arr.Length];
            for (var i = 0; i < arr.Length; i++)
            {
                var e = arr.GetValue(i);
                if (e == null) { targets[i] = new RegVmTarget(); continue; }
                var del = fields[0].GetValue(e) as Delegate;
                targets[i] = new RegVmTarget
                {
                    WrapperName = del?.Method.Name,
                    ReturnKind = Convert.ToInt32(fields[1].GetValue(e)),
                    ArgCount = (int)fields[2].GetValue(e),
                    ObjArgMask = (int)fields[3].GetValue(e)
                };
            }

            return targets;
        }

        private static int[] ToInts(Array arr)
        {
            if (arr == null)
                return new int[0];
            var result = new int[arr.Length];
            for (var i = 0; i < arr.Length; i++)
                result[i] = Convert.ToInt32(arr.GetValue(i));
            return result;
        }

        private static bool IsIntPtrArray(TypeSig sig)
        {
            if (!(sig is SZArraySig arr))
                return false;
            var e = arr.Next;
            if (e.ElementType == ElementType.I)
                return true;
            return e is TypeDefOrRefSig tdr && tdr.TypeRef != null && tdr.TypeRef.Name == "IntPtr";
        }

        private static TypeDef ResolveType(ModuleDef module, TypeSig sig)
        {
            if (sig is ClassSig cs)
            {
                var tdr0 = cs.TypeDefOrRef;
                return tdr0 as TypeDef ?? (tdr0 as TypeRef)?.Resolve();
            }

            if (sig is TypeDefOrRefSig tdr)
            {
                if (tdr.TypeDef != null)
                    return tdr.TypeDef;
                if (tdr.TypeRef != null)
                    return tdr.TypeRef.Resolve();
            }

            return null;
        }

        private static bool IsExceptionFrameType(TypeDef td)
        {
            var f = td.Fields.Where(x => !x.IsStatic).ToArray();
            if (f.Length != 8)
                return false;
            if (f[0].FieldType.ElementType != ElementType.I4)
                return false;
            if (!(f[1].FieldType is TypeDefOrRefSig || f[1].FieldType is ClassSig) ||
                !(f[2].FieldType is TypeDefOrRefSig || f[2].FieldType is ClassSig))
                return false;
            for (var i = 3; i < 8; i++)
                if (f[i].FieldType.ElementType != ElementType.I4)
                    return false;
            return true;
        }

        private static bool IsExceptionTableType(TypeDef td)
        {
            var f = td.Fields.Where(x => !x.IsStatic).ToArray();
            // newer builds keep the flat frame list as a static field, older ones as the first instance field
            if (f.Length == 5)
                f = f.Skip(1).ToArray();
            if (f.Length != 4)
                return false;
            if (f[0].FieldType.ElementType != ElementType.I4)
                return false;
            if (!(f[1].FieldType is SZArraySig a2 && a2.Next is SZArraySig))
                return false;
            if (!(f[2].FieldType is SZArraySig))
                return false;
            return f[3].FieldType.ElementType == ElementType.Boolean;
        }

        private static bool IsPlainStruct(TypeDef td)
        {
            var f = td.Fields.Where(x => !x.IsStatic).ToArray();
            if (f.Length != 6)
                return false;
            var t0 = f[0].FieldType as TypeDefOrRefSig;
            var etd = t0?.TypeDef ?? t0?.TypeRef?.ResolveTypeDef();
            if (etd == null || !etd.IsEnum)
                return false;
            return f[1].FieldType.ElementType == ElementType.I4 && f[2].FieldType.ElementType == ElementType.I4 &&
                   f[3].FieldType.ElementType == ElementType.I4 && f[4].FieldType.ElementType == ElementType.I4 &&
                   f[5].FieldType.ElementType == ElementType.I8;
        }

        private static bool IsStruct14(TypeDef td)
        {
            if (td.Fields.Count != 8)
                return false;
            var types = td.Fields.Where(x => !x.IsStatic).Select(x => x.FieldType.ElementType).ToArray();
            return types.Length == 8 &&
                   types[0] == ElementType.U1 && types[1] == ElementType.U1 && types[2] == ElementType.U2 &&
                   types[3] == ElementType.I4 && types[4] == ElementType.I4 && types[5] == ElementType.I4 &&
                   types[6] == ElementType.I4 && types[7] == ElementType.I8;
        }

        private static bool IsClass16(ModuleDef module, TypeDef td)
        {
            var f = td.Fields.Where(x => !x.IsStatic).ToArray();
            if (f.Length != 5)
                return false;
            return f[0].FieldType.ElementType == ElementType.I4 && f[1].FieldType.ElementType == ElementType.I4 &&
                   f[2].FieldType.ElementType == ElementType.I4 &&
                   f[3].FieldType is SZArraySig a && a.Next.ElementType == ElementType.I4 &&
                   f[4].FieldType.ElementType == ElementType.I4;
        }

        private static bool IsDelegateHolder(TypeDef td, int fieldCount)
        {
            var f = td.Fields.Where(x => !x.IsStatic).ToArray();
            if (f.Length != fieldCount)
                return false;
            foreach (var fd in f)
                if (fd.FieldType.ElementType != ElementType.Class && fd.FieldType.ElementType != ElementType.Object)
                    return false;
            return true;
        }

        private static bool IsClass17(ModuleDef module, TypeDef td)
        {
            var f = td.Fields.Where(x => !x.IsStatic).ToArray();
            if (f.Length != 8)
                return false;
            // delegate, enum, int x4, bool x2
            return f[0].FieldType.ElementType == ElementType.Class &&
                   f[1].FieldType.ElementType == ElementType.ValueType &&
                   f[2].FieldType.ElementType == ElementType.I4 && f[3].FieldType.ElementType == ElementType.I4 &&
                   f[4].FieldType.ElementType == ElementType.I4 && f[5].FieldType.ElementType == ElementType.I4 &&
                   f[6].FieldType.ElementType == ElementType.Boolean &&
                   f[7].FieldType.ElementType == ElementType.Boolean;
        }
    }
}
