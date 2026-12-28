/*
    Copyright (C) 2021 CodeStrikers.org
    This file is part of NETReactorSlayer.
    NETReactorSlayer is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.
    NETReactorSlayer is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.
    You should have received a copy of the GNU General Public License
    along with NETReactorSlayer.  If not, see <http://www.gnu.org/licenses/>.
*/

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using de4dot.blocks;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using dnlib.IO;
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Helper;

namespace NETReactorSlayer.Core.Stages
{
    internal class MethodDecrypter : IStage
    {
        public void Run(IContext context)
        {
            Context = context;
            try
            {
                CleanModuleInitializerCallees();
                if (!Find() && !Find2())
                {
                    Context.Logger.Warn("Couldn't find any encrypted method.");
                    return;
                }

                var bytes = _encryptedResource.Decrypt();

                // The resource decrypter carries an easy-to-read version signature (V69 = 6.9-era IL,
                // V6X = older 6.x). Record it so the profile can report the exact generation.
                Context.Info.Profile.DecrypterKind = _encryptedResource.DecrypterKind;
                Context.Info.Profile.DecrypterVersion = _encryptedResource.SignatureVersion;

                if (!RestoreMethodsBody(bytes))
                    throw new InvalidOperationException();

                Context.Info.NecroBit = true;
                Context.Info.Profile.NecroBitDetected = true;
                Context.Info.Profile.NecroBitGeneration = _necroBit77 ? "7.x body table" : "legacy native";
                Context.Info.Profile.NecroBitBodiesRestored = _restoredBodies;
                Cleaner.AddResourceToBeRemoved(_encryptedResource.EmbeddedResource);
                Cleaner.AddCallToBeRemoved(_encryptedResource.DecrypterMethod);
                // Used to print the module's total method count here, which proved nothing.
                Context.Logger.Info(_restoredBodies > 0
                    ? $"{_restoredBodies} Method bodies restored."
                    : "Method bodies patched (count not available for this NE layout).");
                ReportSuspiciousBodies();
            }
            catch (Exception ex)
            {
                // A "decrypter" can be matched on a build that does not encrypt method bodies at all (NE's
                // Demo edition, or a newer body-table layout). That is not an error: nothing was modified,
                // because the module is only reloaded once every body has been parsed.
                if (ex is DataReaderException or InvalidOperationException)
                    Context.Logger.Warn(
                        "No method-body table found: this build does not look method-encrypted " +
                        "(or the layout is not supported yet). Methods were left untouched.");
                else
                    Context.Logger.Error(
                        $"An unexpected error occurred during decrypting methods ({ex.GetType().Name}): {ex.Message}.");
            }

            _encryptedResource?.Dispose();
        }

        // Fixed12: newer NE runs control flow obfuscation on its own runtime too. Clean the methods called
        // from <Module>'s constructors first, so the decrypter patterns below can match.
        private void CleanModuleInitializerCallees()
        {
            foreach (var ctor in Context.Module.GlobalType?.FindConstructors() ?? Enumerable.Empty<MethodDef>())
            {
                if (ctor is not { HasBody: true } || !ctor.Body.HasInstructions)
                    continue;
                foreach (var called in ctor.Body.Instructions
                             .Where(x => x.OpCode == OpCodes.Call).Select(x => x.Operand).OfType<MethodDef>()
                             .Where(x => x.HasBody && x.Body.HasInstructions).Distinct().ToList())
                    try
                    {
                        SimpleDeobfuscator.Deobfuscate(called);
                        ConstantPropagation.InlineConstantCalls(called);
                        SimpleDeobfuscator.DeobfuscateBlocks(called);
                        ConstantPropagation.FoldKnownStateJumps(called);
                    }
                    catch { }
            }
        }

        // Bodies that still look encrypted after restoring. Warn-only: false positives are possible.
        private void ReportSuspiciousBodies()
        {
            var nativeLeft = new List<uint>();
            var stubs = new List<uint>();
            foreach (var method in Context.Module.GetTypes().SelectMany(x => x.Methods)
                         .Where(x => x.HasBody && x.Body.HasInstructions))
            {
                var instrs = method.Body.Instructions;
                // Written by RestoreMethodsBody for native-code methods it could not translate.
                if (instrs.Count == 3 && instrs[0].IsLdcI4() && instrs[0].GetLdcI4Value() == unchecked((int)0xDEADC0DE) &&
                    instrs[2].OpCode.Code == Code.Throw)
                    nativeLeft.Add(method.MDToken.Raw);
                // NE's placeholder shape: NoInlining, no locals, "ldnull/ldc.i4/ldstr; ret".
                // Static parameterless "ldc/ldnull; ret" helpers are NE opaque predicates, never encrypted
                // (seen unchanged in the original file), so they are not reported.
                // Property accessors are a common source of false positives: NE leaves tiny
                // "ldc.i4; ret" getters on WPF view models that look like opaque predicates.
                else if (method.IsNoInlining && !method.Body.HasVariables && instrs.Count == 2 &&
                         !method.IsGetter && !method.IsSetter &&
                         (!method.IsStatic || method.MethodSig.Params.Count > 0) &&
                         instrs[1].OpCode.Code == Code.Ret &&
                         (instrs[0].OpCode.Code == Code.Ldnull || instrs[0].IsLdcI4() ||
                          instrs[0].OpCode.Code == Code.Ldstr))
                    stubs.Add(method.MDToken.Raw);
            }

            static string Tokens(IEnumerable<uint> tokens) =>
                string.Join(", ", tokens.Take(20).Select(x => $"0x{x:X8}"));

            if (nativeLeft.Count > 0)
                Context.Logger.Warn(
                    $"{nativeLeft.Count} native-code method(s) could not be restored (throw 0xDEADC0DE): {Tokens(nativeLeft)}");
            if (stubs.Count > 0)
                Context.Logger.Warn(
                    $"{stubs.Count} method(s) still look like NE stubs (possibly not decrypted): {Tokens(stubs)}");
        }

        private int _restoredBodies;

        private bool Find()
        {
            foreach (var methodDef in Context.Module.GetTypes().SelectMany(type => (from method in type.Methods.ToList()
                         where DotNetUtils.IsMethod(method, "System.UInt32",
                                   "(System.IntPtr,System.IntPtr,System.IntPtr,System.UInt32,System.IntPtr,System.UInt32&)") ||
                               DotNetUtils.IsMethod(method, "System.UInt32",
                                   "(System.UInt64&,System.IntPtr,System.IntPtr,System.UInt32,System.IntPtr&,System.UInt32&)")
                         from methodDef in from x in method.DeclaringType.Methods
                             where x.IsStatic && x.HasBody && x.Body.HasInstructions
                             select x
                         from call in DotNetUtils.GetMethodCalls(methodDef)
                         where call.MDToken.ToInt32() == method.MDToken.ToInt32()
                         select methodDef).Where(methodDef =>
                         EncryptedResource.IsKnownDecrypter(methodDef, Array.Empty<string>(), true))))
            {
                _encryptedResource = new EncryptedResource(Context, methodDef);
                if (_encryptedResource.EmbeddedResource != null)
                    return true;
                _encryptedResource.Dispose();
            }

            return false;
        }

        private bool Find2()
        {
            var staticConstructors = new[]
            {
                Context.Module.EntryPoint?.DeclaringType?.FindStaticConstructor(),
                Context.Module.GlobalType.FindStaticConstructor()
            };

            foreach (var cctor in staticConstructors)
            {
                if (cctor is not { HasBody: true } || !cctor.Body.HasInstructions)
                    continue;
                foreach (var instr in cctor.Body.Instructions.Where(instr => instr.OpCode.Equals(OpCodes.Call)))
                    if (instr.Operand is MethodDef { DeclaringType: not null, HasBody: true } methodDef &&
                        methodDef.Body.HasInstructions)
                        if (DotNetUtils.GetMethod(methodDef.DeclaringType,
                                "System.Security.Cryptography.SymmetricAlgorithm", "()") != null)
                        {
                            if (!EncryptedResource.IsKnownDecrypter(methodDef, Array.Empty<string>(), true))
                                continue;

                            _encryptedResource = new EncryptedResource(Context, methodDef);
                            if (_encryptedResource.EmbeddedResource != null)
                                return true;
                            _encryptedResource.Dispose();
                        }
            }

            return false;
        }

        private bool FindBinaryReaderMethod(out int popCallsCount)
        {
            popCallsCount = 0;
            var decrypterMethod = _encryptedResource.DecrypterMethod;
            var calls = decrypterMethod.Body.Instructions
                .Where(x => x.OpCode.Equals(OpCodes.Callvirt) && x.Operand is MethodDef).Select(x => x.Operand)
                .Cast<MethodDef>();
            foreach (var method in calls)
                try
                {
                    SimpleDeobfuscator.DeobfuscateBlocks(method);
                    if (method.MethodSig.RetType.FullName != "System.Int32" ||
                        method.Body.Instructions.Count != 4)
                        continue;

                    if (!method.Body.Instructions[0].IsLdarg() ||
                        !method.Body.Instructions[1].OpCode.Equals(OpCodes.Ldfld) ||
                        (!method.Body.Instructions[2].OpCode.Equals(OpCodes.Callvirt) &&
                         !method.Body.Instructions[2].OpCode.Equals(OpCodes.Call)) ||
                        !method.Body.Instructions[3].OpCode.Equals(OpCodes.Ret))
                        continue;

                    if (!method.Body.Instructions[2].Operand.ToString()!.Contains("System.Int32"))
                        continue;

                    for (var i = 0; i < decrypterMethod.Body.Instructions.Count; i++)
                        try
                        {
                            var skip = CheckNet6Calls(decrypterMethod, i, method);
                            if (skip)
                            {
                                popCallsCount = 4;
                                break;
                            }

                            if (!decrypterMethod.Body.Instructions[i].IsLdloc() ||
                                !decrypterMethod.Body.Instructions[i + 1].OpCode.Equals(OpCodes.Callvirt) ||
                                decrypterMethod.Body.Instructions[i + 1].Operand is not MethodDef calledMethod ||
                                !decrypterMethod.Body.Instructions[i + 2].OpCode.Equals(OpCodes.Pop))
                                continue;

                            if (MethodEqualityComparer.CompareDeclaringTypes.Equals(calledMethod, method))
                                popCallsCount++;
                        }
                        catch { }
                    
                    return true;
                }
                catch { }

            return false;
        }

        private bool CheckNet6Calls(MethodDef decrypterMethod, int i, MethodDef method)
        {
            //.NET 6+ doesn't only pop 4 times, it assigns them and does some obfuscated things,
            //but they don't seem to be important
            var inst = decrypterMethod.Body.Instructions;
            if (!inst[i].IsLdloc() ||
                !inst[i + 1].OpCode.Equals(OpCodes.Callvirt) ||
                inst[i + 1].Operand is not MethodDef calledMethod1 ||
                !inst[i + 2].IsStloc() ||
                
                !inst[i + 3].IsLdloc() ||
                !inst[i + 4].OpCode.Equals(OpCodes.Callvirt) ||
                inst[i + 4].Operand is not MethodDef calledMethod2 ||
                !inst[i + 5].OpCode.Equals(OpCodes.Stsfld) ||
                
                !inst[i + 6].IsLdloc() ||
                !inst[i + 7].OpCode.Equals(OpCodes.Callvirt) ||
                inst[i + 7].Operand is not MethodDef calledMethod3 ||
                !inst[i + 8].OpCode.Equals(OpCodes.Pop) ||
                
                !inst[i + 9].IsLdloc() ||
                !inst[i + 10].OpCode.Equals(OpCodes.Callvirt) ||
                inst[i + 10].Operand is not MethodDef calledMethod4 ||
                !inst[i + 11].IsStloc())
                return false;

            return MethodEqualityComparer.CompareDeclaringTypes.Equals(calledMethod1, method) &&
                   MethodEqualityComparer.CompareDeclaringTypes.Equals(calledMethod2, method) &&
                   MethodEqualityComparer.CompareDeclaringTypes.Equals(calledMethod3, method) &&
                   MethodEqualityComparer.CompareDeclaringTypes.Equals(calledMethod4, method);
        }

        private bool RestoreMethodsBody(byte[] bytes)
        {
            var dumpedMethods = new DumpedMethods();
            XorEncrypt(bytes, GetXorKey(_encryptedResource.DecrypterMethod));

            // NET Reactor 7.x uses a two-section body table the legacy parser below does not understand.
            // Try it first; it only reloads after a full dry-run validates, so a non-7.x blob falls through.
            if (TryRestoreNecroBit77(bytes))
                return true;

            var isFindDnrMethod = FindDnrCompileMethod(_encryptedResource.DecrypterMethod) != null;
            var methodsDataReader = ByteArrayDataReaderFactory.CreateReader(bytes);

            int tmp;
            if (FindBinaryReaderMethod(out var popCallsCount) && popCallsCount >= 3) // Fixed12: was "> 3"
                for (var i = 0; i < popCallsCount; i++)
                    methodsDataReader.ReadInt32();
            else
            {
                // Fixed12: newer NE reads a variable number of header ints through a wrapper method
                // before the patch table. Count those reads after the XOR-key load.
                var headerInts = CountHeaderInt32Reads();
                for (var i = 0; i < headerInts; i++)
                    methodsDataReader.ReadInt32();
                tmp = methodsDataReader.ReadInt32();
                if ((tmp & -16777216L) == 100663296L)
                    methodsDataReader.ReadInt32();
                else
                    methodsDataReader.Position -= 4U;
            }

            var patchCount = methodsDataReader.ReadInt32();
            if (patchCount > methodsDataReader.BytesLeft / 8)
                patchCount = methodsDataReader.ReadInt32();

            var mode = methodsDataReader.ReadInt32();
            tmp = methodsDataReader.ReadInt32();
            methodsDataReader.Position -= 4U;
            if ((tmp & -16777216L) == 100663296L)
            {
                methodsDataReader.Position += (uint)(8 * patchCount);
                patchCount = methodsDataReader.ReadInt32();
                mode = methodsDataReader.ReadInt32();
                PatchDwords(Context.PeImage, ref methodsDataReader, patchCount);
                while (methodsDataReader.Position < (ulong)(bytes.Length - 1))
                {
                    methodsDataReader.ReadUInt32();
                    var numDwords = methodsDataReader.ReadInt32();
                    PatchDwords(Context.PeImage, ref methodsDataReader, numDwords / 2);
                }
            }
            else
            {
                if (!isFindDnrMethod || mode == 1)
                {
                    PatchDwords(Context.PeImage, ref methodsDataReader, patchCount);
                    var isNewer45Decryption = IsNewer45Decryption(_encryptedResource.DecrypterMethod);
                    var isUsingOffset = !IsUsingRva(_encryptedResource.DecrypterMethod);
                    while (methodsDataReader.Position < (ulong)(bytes.Length - 1))
                    {
                        var rva = (uint)methodsDataReader.ReadInt32();
                        int size;
                        if (!isNewer45Decryption)
                        {
                            methodsDataReader.ReadInt32();
                            size = methodsDataReader.ReadInt32();
                        }
                        else
                            size = methodsDataReader.ReadInt32() * 4;

                        var newData = methodsDataReader.ReadBytes(size);
                        if (Context.Info.NativeStub && isUsingOffset)
                            Context.PeImage.DotNetSafeWriteOffset(rva, newData);
                        else
                            Context.PeImage.DotNetSafeWrite(rva, newData);
                        _restoredBodies++;
                    }
                }
                else
                {
                    var methodDef = Context.PeImage.Metadata.TablesStream.MethodTable;
                    var rvaToIndex = new Dictionary<uint, int>((int)methodDef.Rows);
                    var offset = (uint)methodDef.StartOffset;
                    var i = 0;
                    while (i < methodDef.Rows)
                    {
                        var rva2 = Context.PeImage.OffsetReadUInt32(offset);
                        offset += methodDef.RowSize;
                        if (rva2 != 0U)
                        {
                            if ((Context.PeImage.ReadByte(rva2) & 3) == 2)
                                rva2 += 1U;
                            else
                                rva2 += (uint)(4 * (Context.PeImage.ReadByte(rva2 + 1U) >> 4));
                            rvaToIndex[rva2] = i;
                        }

                        i++;
                    }

                    PatchDwords(Context.PeImage, ref methodsDataReader, patchCount);
                    methodsDataReader.ReadInt32();
                    while (methodsDataReader.Position < (ulong)(bytes.Length - 1))
                    {
                        var rva3 = methodsDataReader.ReadUInt32();
                        var index = methodsDataReader.ReadUInt32();
                        var isNativeCode = index >= 1879048192U;
                        var size2 = methodsDataReader.ReadInt32();
                        var methodData = methodsDataReader.ReadBytes(size2);
                        if (!rvaToIndex.TryGetValue(rva3, out var methodIndex))
                            continue;
                        var methodToken = (uint)(100663297 + methodIndex);
                        if (isNativeCode)
                        {
                            if (DeobUtils.IsCode(_nativeLdci4, methodData))
                            {
                                var int32 = BitConverter.ToUInt32(methodData, 4);
                                methodData = new byte[]
                                {
                                    32, (byte)int32, (byte)(int32 >> 8), (byte)(int32 >> 16), (byte)(int32 >> 24), 42
                                };
                            }
                            else
                                methodData = DeobUtils.IsCode(_nativeLdci40, methodData)
                                    ? new byte[] { 22, 42 }
                                    : new byte[] { 32, 222, 192, 173, 222, 109, 122 };
                        }

                        var dumpedMethod = new DumpedMethod();
                        Context.PeImage.ReadMethodTableRowTo(dumpedMethod,
                            MDToken.ToRID(methodToken));
                        dumpedMethod.code = methodData;
                        var codeReader = Context.PeImage.Reader;
                        codeReader.Position = Context.PeImage.RvaToOffset(dumpedMethod.mdRVA);
                        var mbHeader = MethodBodyParser.ParseMethodBody(ref codeReader, out _,
                            out dumpedMethod.extraSections);
                        Context.PeImage.UpdateMethodHeaderInfo(dumpedMethod, mbHeader);
                        dumpedMethods.Add(dumpedMethod);
                        _restoredBodies++;
                    }
                }
            }

            using (Context.Module)
            {
                if (!isFindDnrMethod || mode == 1)
                    Context.Module = Context.AssemblyModule.Reload(
                        Context.PeImage.PeImageData, CreateDumpedMethodsRestorer(dumpedMethods), null);
                else if (dumpedMethods.Count > 0)
                    Context.Module = Context.AssemblyModule.Reload(
                        Context.ModuleBytes, CreateDumpedMethodsRestorer(dumpedMethods), null);
                else
                    return false;
            }

            return true;
        }

        // NET Reactor 7.x NecroBit body table (AES+XOR-decrypted resource):
        //   [32-byte header][int count1][count1 x (uint ilCodeRva, uint size, byte[size])]        (section 1)
        //   [int count2 ^ Ks(0,1)][count2 x (encrypted 12-byte header, byte[bodyLen])]            (section 2)
        // Each section-2 header decodes (seed 6) to ilCodeRva = r1^Ks(0,2) and bodyLen = r0^Ks(2,2).
        // The runtime JIT hook keys methods by their IL-code pointer (module base + ILCode RVA), so every entry's
        // RVA is a method's ILCode RVA = methodRVA + header size. We map that back to the method token exactly as
        // the legacy native path does, then rebuild each body with DumpedMethodsRestorer (NE keeps the original
        // method header, so its max-stack and local-sig are reused and only the IL code is restored).
        // See results/necrobit_77.md.
        private bool TryRestoreNecroBit77(byte[] bytes)
        {
            try
            {
                if (bytes == null || bytes.Length < 0x28)
                    return false;

                var pos = 0x20; // 32-byte header

                uint ReadU32()
                {
                    var v = BitConverter.ToUInt32(bytes, pos);
                    pos += 4;
                    return v;
                }

                // Dry-run parse. Section 1 is a mix of IL bodies (size > 4) and 4-byte local-signature patches:
                // a size-4 entry writes a StandAloneSig token (table 0x11) at a fat header's localVarSigTok field
                // (methodRVA + 8), restoring the locals the stub header dropped. Section 2 is all IL bodies.
                // FullBody entries (section 1, size > 4) carry a complete method body (header + IL + EH) at the
                // method's RVA; IlCode entries (section 2) carry only IL at the method's ILCode RVA.
                var entries = new List<(uint Rva, byte[] Data, bool FullBody)>();
                var sigPatches = new Dictionary<uint, uint>(); // methodRVA -> localVarSigTok

                var count1 = ReadU32();
                if (count1 == 0 || count1 > 1 << 20)
                    return false;
                for (uint i = 0; i < count1; i++)
                {
                    if (pos + 8 > bytes.Length)
                        return false;
                    var rva = ReadU32();
                    var size = ReadU32();
                    if (size > bytes.Length || pos + size > bytes.Length)
                        return false;
                    if (size == 4 && rva >= 8)
                        sigPatches[rva - 8] = BitConverter.ToUInt32(bytes, pos); // fat header localVarSigTok at rva
                    else
                        entries.Add((rva, Slice(bytes, pos, (int)size), true));
                    pos += (int)size;
                }

                if (pos + 4 > bytes.Length)
                    return false;
                var count2 = ReadU32() ^ (uint)NecroBit77Key(0, 1);
                if (count2 == 0 || count2 > 1 << 20)
                    return false;
                for (uint i = 0; i < count2; i++)
                {
                    if (pos + 12 > bytes.Length)
                        return false;
                    var r0 = ReadU32();
                    var r1 = ReadU32();
                    var r2 = ReadU32();
                    _ = r2; // middle field: metadata the JIT hook uses, not needed to rebuild the IL
                    var rva = r1 ^ (uint)NecroBit77Key(0, 2);
                    var bodyLen = r0 ^ (uint)NecroBit77Key(2, 2);
                    if (bodyLen > bytes.Length || pos + bodyLen > bytes.Length)
                        return false;
                    entries.Add((rva, Slice(bytes, pos, (int)bodyLen), false));
                    pos += (int)bodyLen;
                }

                if (pos != bytes.Length)
                    return false;

                // Map both a method's RVA (for full-body entries) and its ILCode RVA (methodRVA adjusted past the
                // header, for IL-only entries) to the method index, so an entry resolves to its method token.
                var methodTable = Context.PeImage.Metadata.TablesStream.MethodTable;
                var ilCodeToIndex = new Dictionary<uint, int>((int)methodTable.Rows);
                var methodRvaToIndex = new Dictionary<uint, int>((int)methodTable.Rows);
                var rowOffset = (uint)methodTable.StartOffset;
                for (var i = 0; i < methodTable.Rows; i++)
                {
                    var rva = Context.PeImage.OffsetReadUInt32(rowOffset);
                    rowOffset += methodTable.RowSize;
                    if (rva == 0)
                        continue;
                    methodRvaToIndex[rva] = i;
                    var ilRva = rva;
                    if ((Context.PeImage.ReadByte(rva) & 3) == 2)
                        ilRva += 1U;
                    else
                        ilRva += (uint)(4 * (Context.PeImage.ReadByte(rva + 1U) >> 4));
                    ilCodeToIndex[ilRva] = i;
                }

                var dumpedMethods = new DumpedMethods();
                var unrestored = new List<uint>();
                var nbDbg = Environment.GetEnvironmentVariable("NE_DEBUG_NB") == "1";
                if (nbDbg)
                    foreach (var e in entries)
                        Console.WriteLine($"[nb] entry rva=0x{e.Rva:x} len={e.Data.Length} full={e.FullBody} flags={(e.Data.Length >= 2 ? BitConverter.ToUInt16(e.Data, 0).ToString("x4") : "-")} codeSize={(e.Data.Length >= 8 ? BitConverter.ToInt32(e.Data, 4).ToString() : "-")}");
                foreach (var (rva, data, fullBody) in entries)
                    try
                    {
                    int methodIndex;
                    var dumpedMethod = new DumpedMethod();
                    if (fullBody)
                    {
                        // A complete method body (header + IL + EH) stored at the method's RVA: parse it for every
                        // header field, so methods with locals come back intact.
                        if (!methodRvaToIndex.TryGetValue(rva, out methodIndex))
                            continue;
                        var token = (uint)(0x06000001 + methodIndex);
                        var body = data;
                        // NET Reactor stores these with the "more sections" flag set but drops the exception-handler
                        // table, so a method with try/catch/finally cannot be rebuilt from this resource alone. Its
                        // handler table is only assembled in memory by NE's loader, so recover it dynamically
                        // (unless --static-only); failing that, keep the stub and report the method.
                        // The fat header is 12 bytes and the dropped EH section leaves only <4 bytes of alignment
                        // padding after the IL code, so a "more sections" body with a tail shorter than a section
                        // header (4 bytes) has no handler table stored.
                        var moreSects = data.Length >= 12 && (data[0] & 3) == 3 &&
                                        (BitConverter.ToUInt16(data, 0) & 0x08) != 0;
                        var tail = moreSects ? data.Length - 12 - BitConverter.ToInt32(data, 4) : 0;
                        if (moreSects && tail < 4)
                        {
                            var recovered = Context.Options.StaticOnly ? null : TryRecoverEhBody(token);
                            if (recovered == null)
                            {
                                unrestored.Add(token);
                                continue;
                            }

                            body = recovered;
                        }

                        Context.PeImage.ReadMethodTableRowTo(dumpedMethod, MDToken.ToRID(token));
                        var bodyReader = ByteArrayDataReaderFactory.CreateReader(body);
                        var header = MethodBodyParser.ParseMethodBody(ref bodyReader, out dumpedMethod.code,
                            out dumpedMethod.extraSections);
                        Context.PeImage.UpdateMethodHeaderInfo(dumpedMethod, header);
                        dumpedMethod.mhLocalVarSigTok = header.LocalVarSigTok;
                    }
                    else
                    {
                        // IL code only: keep the stub's header (NE preserves max-stack) and restore the locals the
                        // stub dropped from the section-1 signature patch.
                        if (!ilCodeToIndex.TryGetValue(rva, out methodIndex))
                            continue;
                        Context.PeImage.ReadMethodTableRowTo(dumpedMethod, MDToken.ToRID((uint)(0x06000001 + methodIndex)));
                        dumpedMethod.code = data;
                        var codeReader = Context.PeImage.Reader;
                        codeReader.Position = Context.PeImage.RvaToOffset(dumpedMethod.mdRVA);
                        var mbHeader = MethodBodyParser.ParseMethodBody(ref codeReader, out _,
                            out dumpedMethod.extraSections);
                        Context.PeImage.UpdateMethodHeaderInfo(dumpedMethod, mbHeader);
                        if (sigPatches.TryGetValue(dumpedMethod.mdRVA, out var sigTok))
                            dumpedMethod.mhLocalVarSigTok = sigTok;
                    }

                    dumpedMethods.Add(dumpedMethod);
                    _restoredBodies++;
                    }
                    catch
                    {
                        // One malformed entry must not abort the whole restore.
                    }

                // Nothing mapped: this was not the 7.x layout (or the wrong module). Leave it for the legacy parser.
                if (dumpedMethods.Count == 0)
                {
                    _restoredBodies = 0;
                    return false;
                }

                if (unrestored.Count > 0)
                    Context.Logger.Warn(
                        $"{unrestored.Count} method(s) with exception handlers kept their stub (handler table not " +
                        "recoverable" + (Context.Options.StaticOnly ? "; --static-only disables dynamic recovery" : "") +
                        "): " + string.Join(", ", unrestored.Take(20).Select(x => $"0x{x:X8}")));

                using (Context.Module)
                    Context.Module = Context.AssemblyModule.Reload(
                        Context.ModuleBytes, CreateDumpedMethodsRestorer(dumpedMethods), null);
                _necroBit77 = true;
                return true;
            }
            catch
            {
                _restoredBodies = 0;
                return false;
            }
        }

        private static byte[] Slice(byte[] source, int start, int length)
        {
            var result = new byte[length];
            Array.Copy(source, start, result, 0, length);
            return result;
        }

        private bool _loaderRan;
        private bool _loaderFailed;
        private bool _necroBit77;

        // NET Reactor only assembles an exception-handler method's handler table in memory, at load time, so it is
        // not in the static resource. Running the protected module's initializer lets NE's loader build it, after
        // which reflection can read the method's real IL, locals and EH clauses. This re-serializes them into a
        // complete fat method body (header + IL + fat EH section) the restorer can rebuild. Best-effort: any
        // failure returns null and the method keeps its stub. Not used under --static-only.
        private byte[] TryRecoverEhBody(uint token)
        {
            var dbg = Environment.GetEnvironmentVariable("NE_DEBUG_NB") == "1";
            if (_loaderFailed || Context.Assembly == null)
            {
                if (dbg) Console.WriteLine($"[nb] {token:x8}: skipped loaderFailed={_loaderFailed} asm={(Context.Assembly == null ? "null" : "ok")}");
                return null;
            }
            try
            {
                var module = Context.Assembly.ManifestModule;
                if (!_loaderRan)
                {
                    try { System.Runtime.CompilerServices.RuntimeHelpers.RunModuleConstructor(module.ModuleHandle); }
                    catch (Exception ex) { if (dbg) Console.WriteLine("[nb] module cctor threw: " + ex); throw; }
                    _loaderRan = true;
                }

                var body = module.ResolveMethod((int)token)?.GetMethodBody();
                var il = body?.GetILAsByteArray();
                if (dbg) Console.WriteLine($"[nb] {token:x8}: il={(il == null ? "null" : il.Length.ToString())} clauses={(body == null ? -1 : body.ExceptionHandlingClauses.Count)} locals={(body == null ? -1 : body.LocalVariables.Count)}");
                // The loader may not have patched the in-memory body (e.g. the net6 CLI cannot run NE's
                // JIT hook): GetMethodBody then returns the on-disk stub (nop nop ldnull ret) with no clauses.
                // Never treat that stub as the recovered body.
                if (il == null || il.Length <= 4 || body.ExceptionHandlingClauses.Count == 0)
                    return null;

                var eh = new List<byte>();
                var clauses = body.ExceptionHandlingClauses;
                if (clauses.Count > 0)
                {
                    var dataSize = 4 + 24 * clauses.Count;
                    eh.Add(0x41); // fat EH section (CorILMethod_Sect_EHTable | CorILMethod_Sect_FatFormat)
                    eh.Add((byte)dataSize);
                    eh.Add((byte)(dataSize >> 8));
                    eh.Add((byte)(dataSize >> 16));
                    foreach (var c in clauses)
                    {
                        var flags = c.Flags switch
                        {
                            System.Reflection.ExceptionHandlingClauseOptions.Filter => 1u,
                            System.Reflection.ExceptionHandlingClauseOptions.Finally => 2u,
                            System.Reflection.ExceptionHandlingClauseOptions.Fault => 4u,
                            _ => 0u
                        };
                        uint extra;
                        if (c.Flags == System.Reflection.ExceptionHandlingClauseOptions.Clause)
                        {
                            // c.CatchType.MetadataToken is the type's token in ITS module (mscorlib), not in this
                            // one. Resolve the catch type to a token valid here, or the clause is unverifiable.
                            var catchTok = ResolveTypeTokenInModule(c.CatchType);
                            if (catchTok == 0)
                                return null;
                            extra = catchTok;
                        }
                        else
                        {
                            extra = c.Flags == System.Reflection.ExceptionHandlingClauseOptions.Filter
                                ? (uint)c.FilterOffset
                                : 0u;
                        }
                        AddU32(eh, flags);
                        AddU32(eh, (uint)c.TryOffset);
                        AddU32(eh, (uint)c.TryLength);
                        AddU32(eh, (uint)c.HandlerOffset);
                        AddU32(eh, (uint)c.HandlerLength);
                        AddU32(eh, extra);
                    }
                }

                var result = new List<byte>();
                var headerFlags = 0x3 | (body.InitLocals ? 0x10 : 0) | (clauses.Count > 0 ? 0x8 : 0);
                var flagsSize = (ushort)(headerFlags | (3 << 12)); // 3-dword fat header
                result.Add((byte)flagsSize);
                result.Add((byte)(flagsSize >> 8));
                result.Add((byte)body.MaxStackSize);
                result.Add((byte)(body.MaxStackSize >> 8));
                AddU32(result, (uint)il.Length);
                AddU32(result, (uint)body.LocalSignatureMetadataToken);
                result.AddRange(il);
                if (eh.Count > 0)
                {
                    while (result.Count % 4 != 0)
                        result.Add(0);
                    result.AddRange(eh);
                }

                return result.ToArray();
            }
            catch (Exception ex)
            {
                if (dbg) Console.WriteLine($"[nb] {token:x8}: recovery failed: {ex.GetType().Name}: {ex.Message}");
                _loaderFailed = true; // if the loader cannot run (anti-tamper, platform), do not retry per method
                return null;
            }
        }

        // Finds the token, valid in the module being deobfuscated, for a catch type recovered at run time.
        // Reload rebuilds from the original bytes, so only a ref that already exists there can be used; a catch
        // type the module never referenced returns 0 and the method keeps its stub.
        private uint ResolveTypeTokenInModule(Type type)
        {
            if (type == null)
                return 0;
            var fullName = type.FullName?.Replace('+', '/'); // dnlib's separator for nested types
            foreach (var typeRef in Context.Module.GetTypeRefs())
                if (typeRef.FullName == fullName)
                    return typeRef.MDToken.Raw;
            foreach (var typeDef in Context.Module.GetTypes())
                if (typeDef.FullName == fullName)
                    return typeDef.MDToken.Raw;
            return 0;
        }

        private static void AddU32(List<byte> list, uint value)
        {
            list.Add((byte)value);
            list.Add((byte)(value >> 8));
            list.Add((byte)(value >> 16));
            list.Add((byte)(value >> 24));
        }

        // NET Reactor 7.x section-2 keystream (the MurmurHash3 finalizer NE embeds; constants are version-fixed).
        // seed is the constant 6 this NE version uses; ctr selects the reader (2 for the 3-int body header).
        internal static int NecroBit77Key(int idx, int ctr)
        {
            const int seed = 6;
            var num = unchecked(-1556008596 ^ (seed + 1) * -1640531527 ^ (idx + 3) * -2048144789 ^
                                (ctr + 7) * -1028477387);
            var num2 = unchecked((int)((num ^ (uint)num >> 16) * 2146121005));
            var num3 = unchecked((num2 ^ (int)((uint)num2 >> 15)) * -2073254261);
            return unchecked((num3 ^ (int)((uint)num3 >> 16)) | 0x40000000);
        }

        private static bool IsNewer45Decryption(MethodDef method)
        {
            if (method?.Body == null)
                return false;
            for (var i = 0; i < method.Body.Instructions.Count - 4; i++)
                if (method.Body.Instructions[i].IsLdcI4())
                    if (method.Body.Instructions[i + 1].OpCode.Code.Equals(Code.Mul))
                        if (method.Body.Instructions[i + 2].IsLdcI4())
                            if (method.Body.Instructions[i + 3].OpCode.Code.Equals(Code.Ldloca_S) ||
                                method.Body.Instructions[i + 3].OpCode.Code.Equals(Code.Ldloca))
                                if (method.Body.Instructions[i + 4].OpCode.Code.Equals(Code.Call))
                                    return true;
            return false;
        }

        private static bool IsUsingRva(MethodDef method)
        {
            if (method?.Body == null)
                return false;
            var instrs = method.Body.Instructions;
            return instrs.Where((t, i) => t.OpCode.Equals(OpCodes.Ldloca_S) &&
                                          instrs[i + 1].OpCode.Equals(OpCodes.Ldsfld) &&
                                          instrs[i + 2].OpCode.Equals(OpCodes.Ldloc_S) &&
                                          instrs[i + 3].OpCode.Equals(OpCodes.Conv_I8) &&
                                          instrs[i + 4].OpCode.Equals(OpCodes.Add) &&
                                          instrs[i + 5].OpCode.Equals(OpCodes.Ldloc_S) &&
                                          instrs[i + 6].OpCode.Equals(OpCodes.Conv_I8) &&
                                          instrs[i + 7].OpCode.Equals(OpCodes.Sub) &&
                                          instrs[i + 8].OpCode.Code.Equals(Code.Call)).Any();
        }

        private static CompileMethodType GetCompileMethodType(IMethod method, string paramStruct = null)
        {
            if (DotNetUtils.IsMethod(method, "System.UInt32",
                    "(System.UInt64&,System.IntPtr,System.IntPtr,System.UInt32,System.IntPtr&,System.UInt32&)"))
                return CompileMethodType.V1;
            
            if (DotNetUtils.IsMethod(method, "System.UInt32",
                    "(System.IntPtr,System.IntPtr,System.IntPtr,System.UInt32,System.IntPtr,System.UInt32&)"))
                return CompileMethodType.V2;
            
            if (paramStruct != null && DotNetUtils.IsMethod(method, "System.UInt32",
                    $"(System.IntPtr,System.IntPtr,{paramStruct}&,System.UInt32,System.IntPtr,System.UInt32&)"))
                return CompileMethodType.V3;

            // Fixed12: same shape with any by-ref struct as the 3rd parameter, when the struct is not known yet.
            return paramStruct == null && method is MethodDef { MethodSig: { } sig } &&
                   sig.RetType.FullName == "System.UInt32" && sig.Params.Count == 6 &&
                   sig.Params[0].FullName == "System.IntPtr" && sig.Params[1].FullName == "System.IntPtr" &&
                   sig.Params[2].IsByRef && sig.Params[3].FullName == "System.UInt32" &&
                   sig.Params[4].FullName == "System.IntPtr" && sig.Params[5].FullName == "System.UInt32&"
                ? CompileMethodType.V3
                : CompileMethodType.Unknown;
        }

        // Fixed12 port. Returns how many header ints the decrypter skips (0 = not this layout).
        private int CountHeaderInt32Reads()
        {
            var instrs = _encryptedResource.DecrypterMethod.Body.Instructions;
            var keyPos = GetXorKeyPos(_encryptedResource.DecrypterMethod);
            var readInt32 = keyPos > 0 ? FindBinaryReaderReadInt32Method() : null;
            if (readInt32 == null)
                return 0;

            var reads = 0;
            var found = false;
            for (var i = keyPos; i < instrs.Count; i++)
            {
                if (instrs[i].OpCode == OpCodes.Callvirt && instrs[i].Operand?.ToString().Contains("ResolveMethod") == true)
                {
                    found = true;
                    break;
                }

                // "ldloc; ldc.i4.4; bne.un": two of the counted ints belong to a special case.
                if (i + 2 < instrs.Count && instrs[i].IsLdloc() && instrs[i + 1].OpCode == OpCodes.Ldc_I4_4 &&
                    (instrs[i + 2].OpCode == OpCodes.Bne_Un || instrs[i + 2].OpCode == OpCodes.Bne_Un_S))
                {
                    reads -= 2;
                    found = true;
                    break;
                }

                if ((instrs[i].OpCode == OpCodes.Callvirt || instrs[i].OpCode == OpCodes.Call) &&
                    instrs[i].Operand == readInt32)
                    reads++;
            }

            return found && reads >= 3 ? reads : 0;
        }

        private static int GetXorKeyPos(MethodDef method)
        {
            for (var i = 0; i < method.Body.Instructions.Count - 1; i++)
                if (method.Body.Instructions[i].OpCode.Code == Code.Ldind_I8 &&
                    (method.Body.Instructions[i + 1].IsLdcI4() || method.Body.Instructions[i + 1].OpCode.Code == Code.Ldc_I8))
                    return i;
            return -1;
        }

        // An "int ReadInt32()" wrapper (ldarg; ldfld; call(virt) ...Int32...; ret) whose result the decrypter pops.
        private MethodDef FindBinaryReaderReadInt32Method()
        {
            var decrypter = _encryptedResource.DecrypterMethod;
            var instrs = decrypter.Body.Instructions;
            foreach (var method in instrs.Where(x => x.OpCode == OpCodes.Callvirt).Select(x => x.Operand)
                         .OfType<MethodDef>().Distinct())
                try
                {
                    SimpleDeobfuscator.DeobfuscateBlocks(method);
                    var body = method.Body.Instructions;
                    if (method.MethodSig.RetType.FullName != "System.Int32" || body.Count != 4 ||
                        !body[0].IsLdarg() || body[1].OpCode != OpCodes.Ldfld ||
                        (body[2].OpCode != OpCodes.Callvirt && body[2].OpCode != OpCodes.Call) ||
                        body[3].OpCode != OpCodes.Ret || body[2].Operand?.ToString().Contains("System.Int32") != true)
                        continue;

                    for (var i = 0; i + 2 < instrs.Count; i++)
                        if (instrs[i].IsLdloc() && instrs[i + 1].OpCode == OpCodes.Callvirt &&
                            instrs[i + 1].Operand is MethodDef called && instrs[i + 2].OpCode == OpCodes.Pop &&
                            MethodEqualityComparer.CompareDeclaringTypes.Equals(called, method))
                            return method;
                }
                catch { }

            return null;
        }

        private static DumpedMethodsRestorer CreateDumpedMethodsRestorer(DumpedMethods dumpedMethods)
        {
            if (dumpedMethods == null || dumpedMethods.Count == 0)
                return null;
            return new DumpedMethodsRestorer(dumpedMethods);
        }

        private static long GetXorKey(MethodDef method)
        {
            for (var i = 0; i < method.Body.Instructions.Count - 1; i++)
            {
                if (method.Body.Instructions[i].OpCode.Code.Equals(Code.Ldind_I8))
                {
                    var ldci4 = method.Body.Instructions[i + 1];
                    long result;
                    if (ldci4.IsLdcI4())
                        result = ldci4.GetLdcI4Value();
                    else
                    {
                        if (!ldci4.OpCode.Code.Equals(Code.Ldc_I8))
                            goto Continue;
                        result = (long)ldci4.Operand;
                    }

                    return result;
                }

                Continue: ;
            }

            return 0;
        }

        private static MethodDef FindDnrCompileMethod(MethodDef methodDef)
        {
            var type = methodDef.DeclaringType;
            var methodCandidates = (from method in type.Methods
                where method.IsStatic && method.Body != null
                let sig = method.MethodSig
                where sig != null && sig.Params.Count == 6
                select method).ToList();
            var dnrCompileMethod = methodCandidates.FirstOrDefault(method => GetCompileMethodType(method) != CompileMethodType.Unknown);

            if (dnrCompileMethod == null)
            {
                //.NET 6+ has a different compile method signature
                var paramStruct = type.NestedTypes.FirstOrDefault(typeDef => 
                    typeDef.Fields.Count == 4 && 
                    typeDef.Fields[0].FieldType.FullName == "System.IntPtr" && 
                    typeDef.Fields[1].FieldType.FullName == "System.IntPtr" && 
                    typeDef.Fields[2].FieldType.FullName == "System.IntPtr" && 
                    typeDef.Fields[3].FieldType.FullName == "System.Int32");

                if (paramStruct != null)
                {
                    var operands = methodDef.Body.Instructions
                        .Where(x => x.OpCode.Equals(OpCodes.Ldftn) && x.Operand is MethodDef)
                        .Select(x => x.Operand);
                    dnrCompileMethod = methodCandidates.Where(method =>
                        GetCompileMethodType(method, paramStruct.FullName) != CompileMethodType.Unknown)
                        .FirstOrDefault(x => operands.Contains(x));
                }
            }

            return dnrCompileMethod;
        }

        private static void PatchDwords(MyPeImage peImage, ref DataReader reader, int count)
        {
            for (var i = 0; i < count; i++)
            {
                var rva = reader.ReadUInt32();
                var data = reader.ReadUInt32();
                peImage.DotNetSafeWrite(rva, BitConverter.GetBytes(data));
            }
        }

        private static void XorEncrypt(byte[] data, long xorKey)
        {
            if (xorKey == 0L)
                return;
            var stream = new MemoryStream(data);
            var reader = new BinaryReader(stream);
            var writer = new BinaryWriter(stream);
            var count = data.Length / 8;
            for (var i = 0; i < count; i++)
            {
                var val = reader.ReadInt64();
                val ^= xorKey;
                stream.Position -= 8L;
                writer.Write(val);
            }
        }


        private IContext Context { get; set; }
        private readonly short[] _nativeLdci4 = { 85, 139, 236, 184, -1, -1, -1, -1, 93, 195 };
        private readonly short[] _nativeLdci40 = { 85, 139, 236, 51, 192, 93, 195 };
        private EncryptedResource _encryptedResource;

        private enum CompileMethodType { Unknown, V1, V2, V3 }
    }
}
