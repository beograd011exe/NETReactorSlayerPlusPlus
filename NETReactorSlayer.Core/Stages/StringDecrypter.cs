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
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Text;
using de4dot.blocks;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using HarmonyLib;
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Helper;
using Code = dnlib.DotNet.Emit.Code;

namespace NETReactorSlayer.Core.Stages
{
    internal class StringDecrypter : IStage
    {
        public void Run(IContext context)
        {
            Context = context;
            try
            {
                long count;

                try
                {
                    if (Find())
                    {
                        _decryptedResource = _encryptedResource.Decrypt();
                        if (_encryptedResource.IsSplitDecrypter)
                            _stringOffsets = GetStringOffsets(_decryptedResource) ??
                                             throw new InvalidOperationException("Invalid string table.");
                        count = InlineStringsStatically();
                        if (count == 0)
                            DumpStringTable();
                    }
                    else
                        throw new Exception();

                    if (count == 0)
                        throw new Exception();

                    if (_failures == 0)
                    {
                        Cleaner.AddMethodToBeRemoved(_encryptedResource.DecrypterMethod);
                        Cleaner.AddResourceToBeRemoved(_encryptedResource.EmbeddedResource);
                    }
                    else
                        Context.Logger.Warn(
                            $"{_failures} string call(s) could not be decrypted; the decrypter and its resource were kept.");
                }
                catch { count = InlineStringsDynamically(); }


                if (count > 0)
                {
                    Context.Info.Profile.StringEncryption = true;
                    Context.Info.Profile.StringsDecrypted += (int)count;
                    Context.Logger.Info(count + " Strings decrypted.");
                }
                else if (Context.Info.Profile.StringsDecrypted == 0) // the VM stage may have inlined them already
                    Context.Logger.Warn("Couldn't find any encrypted string.");
            }
            catch (Exception ex)
            {
                Context.Logger.Error($"An unexpected error occurred during decrypting strings. {ex.Message}.");
            }

            try
            {
                var folded = new StringConcatFolder(Context.Module).Run();
                if (folded > 0)
                    Context.Logger.Info(folded + " Constant string expressions folded.");
            }
            catch (Exception ex)
            {
                Context.Logger.Error($"Constant string folding failed ({ex.GetType().Name}): {ex.Message}");
            }

            _encryptedResource?.Dispose();
        }

        // Newer NE hides string offsets behind fields that its code-virtualization VM initializes
        // ("Decrypt(0x41F58D5D ^ holder.m_x)"), so no call site has a constant argument. The table itself is
        // still static: [int32 length][UTF-16 bytes] records. Walk it and save every string for the analyst.
        private void DumpStringTable()
        {
            if (_key != null || _decryptedResource == null)
                return;
            var strings = new List<string>();
            for (var offset = 0; offset + 4 <= _decryptedResource.Length;)
            {
                var length = BitConverter.ToInt32(_decryptedResource, offset);
                if (length < 0 || length % 2 != 0 || offset + 4 + length > _decryptedResource.Length)
                    break;
                strings.Add($"0x{offset:X8}\t{Encoding.Unicode.GetString(_decryptedResource, offset + 4, length)}");
                offset += 4 + length;
            }

            if (strings.Count == 0)
                return;
            var path = System.IO.Path.Combine(Context.Options.SourceDir, Context.Options.SourceFileName + "_strings.txt");
            try
            {
                System.IO.File.WriteAllLines(path, strings);
                Context.Logger.Warn($"String call sites use runtime keys; {strings.Count} strings from the table saved to: " +
                                    System.IO.Path.GetFileName(path));
            }
            catch (Exception ex)
            {
                Context.Logger.Warn($"Couldn't save string table ({ex.Message}).");
            }
        }

        // The split decrypter indexes the whole table up front and rejects one that is not consumed exactly.
        internal static HashSet<int> GetStringOffsets(byte[] table)
        {
            var offsets = new HashSet<int>();
            var offset = 0;
            while (offset < table.Length)
            {
                if (table.Length - offset < 4)
                    return null;
                var length = BitConverter.ToInt32(table, offset);
                if (length < 0 || length > table.Length - offset - 4)
                    return null;
                offsets.Add(offset);
                offset += 4 + length;
            }

            return offsets;
        }

        private bool Find()
        {
            foreach (var type in Context.Module.GetTypes())
                try
                {
                    if (type.BaseType != null && type.BaseType.FullName != "System.Object")
                        continue;
                    foreach (var method in from method in type.Methods
                             where method.IsStatic && method.HasBody
                             where DotNetUtils.IsMethod(method, "System.String", "(System.Int32)")
                             where EncryptedResource.IsKnownDecrypter(method, new[] { "System.String" }, true) ||
                                   EncryptedResource.TryFindSplitDecrypter(method, out _, out _)
                             select method)
                    {
                        FindKeyIv(method);

                        EncryptedResource resource = null;

                        try
                        {
                            resource = new EncryptedResource(Context, method, new[] { "System.String" });
                            if (resource.EmbeddedResource != null)
                            {
                                if (_decrypterMethods.Any(x => x.Value == resource.EmbeddedResource.Name) ||
                                    _decrypterMethods.Count == 0)
                                    _decrypterMethods.Add(resource.DecrypterMethod, resource.EmbeddedResource.Name);

                                if (_encryptedResource == null)
                                    _encryptedResource = resource;
                                else
                                    resource.Dispose();

                                continue;
                            }
                        }
                        catch { }

                        resource?.Dispose();
                    }
                }
                catch { }

            return _decrypterMethods.Count > 0;
        }

        private void FindKeyIv(MethodDef method)
        {
            var requiredTypes = new[]
            {
                "System.Byte[]",
                "System.IO.MemoryStream",
                "System.Security.Cryptography.CryptoStream"
            };
            foreach (var instructions in from calledMethod in DotNetUtils.GetCalledMethods(Context.Module, method)
                     where calledMethod.DeclaringType == method.DeclaringType
                     where calledMethod.MethodSig.GetRetType().GetFullName() == "System.Byte[]"
                     let localTypes = new LocalTypes(calledMethod)
                     where localTypes.All(requiredTypes)
                     select calledMethod.Body.Instructions)
            {
                byte[] newKey = null, newIv = null;
                for (var i = 0; i < instructions.Count && (newKey == null || newIv == null); i++)
                {
                    var instr = instructions[i];
                    if (instr.OpCode.Code != Code.Ldtoken)
                        continue;
                    if (instr.Operand is not FieldDef field)
                        continue;
                    if (field.InitialValue == null)
                        continue;
                    switch (field.InitialValue.Length)
                    {
                        case 32:
                            newKey = field.InitialValue;
                            break;
                        case 16:
                            newIv = field.InitialValue;
                            break;
                    }
                }

                if (newKey == null || newIv == null)
                    continue;

                _stringDecrypterVersion = new LocalTypes(method).Exists("System.IntPtr")
                    ? StringDecrypterVersion.V38
                    : StringDecrypterVersion.V37;

                _key = newKey;
                _iv = newIv;
                return;
            }
        }

        private string Decrypt(int offset)
        {
            if (_key == null)
            {
                if (_stringOffsets != null && !_stringOffsets.Contains(offset))
                    return string.Empty; // what the runtime returns for a key that is not a record start

                var length = BitConverter.ToInt32(_decryptedResource, offset);
                return Encoding.Unicode.GetString(_decryptedResource, offset + 4, length);
            }

            byte[] encryptedStringData;
            switch (_stringDecrypterVersion)
            {
                case StringDecrypterVersion.V37:
                {
                    var fileOffset = BitConverter.ToInt32(_decryptedResource, offset);
                    var length = BitConverter.ToInt32(Context.ModuleBytes, fileOffset);
                    encryptedStringData = new byte[length];
                    Array.Copy(Context.ModuleBytes, fileOffset + 4, encryptedStringData, 0, length);
                    break;
                }
                case StringDecrypterVersion.V38:
                {
                    var rva = BitConverter.ToUInt32(_decryptedResource, offset);
                    var length = Context.PeImage.ReadInt32(rva);
                    encryptedStringData = Context.PeImage.ReadBytes(rva + 4, length);
                    break;
                }
                default:
                    throw new ApplicationException("Unknown string decrypter version");
            }

            return Encoding.Unicode.GetString(DeobUtils.AesDecrypt(encryptedStringData, _key, _iv));
        }

        private long InlineStringsStatically()
        {
            bool IsDecrypterMethod(IMDTokenProvider method) => method != null &&
                                                               _decrypterMethods.Any(x =>
                                                                   x.Key.Equals(method) || x.Key.MDToken.ToInt32()
                                                                       .Equals(method.MDToken.ToInt32()));

            long count = 0;
            foreach (var method in Context.Module.GetTypes().SelectMany(type =>
                         (from x in type.Methods where x.HasBody && x.Body.HasInstructions select x)
                         .ToArray()))
            {
                SimpleDeobfuscator.DeobfuscateBlocks(method);

                // NET Reactor 7.x computes each string key from the previous decrypted string's Length, so a
                // call site only reveals a constant key after the one before it is inlined. Iterate per method:
                // fold arithmetic (which turns a freshly inlined "ldstr S" plus its get_Length into a constant),
                // propagate the key locals, inline every call whose key is now constant, and repeat until a pass
                // adds nothing.
                var failedSites = new HashSet<Instruction>();
                bool progressed;
                do
                {
                    // Keep iterating while ANY pass changes something, not only when a string is inlined: a
                    // get_Length fold and a copy-propagation often have to happen in one round before the next
                    // string's key becomes constant in the following round.
                    progressed = ConstantPropagation.NeutralizeFlatteningBase(method) > 0;
                    progressed |= ConstantPropagation.PropagateLocalCopies(method) > 0;
                    progressed |= ArithmeticFolder.Fold(method) > 0;
                    progressed |= ConstantPropagation.InlineSingleAssignedInts(method) > 0;
                    progressed |= ConstantPropagation.InlineStateLocals(method) > 0;

                    for (var i = 0; i + 1 < method.Body.Instructions.Count; i++)
                    {
                        if (!method.Body.Instructions[i].IsLdcI4() ||
                            !method.Body.Instructions[i + 1].OpCode.Equals(OpCodes.Call) ||
                            method.Body.Instructions[i + 1].Operand is not IMethod calledMethod)
                            continue;

                        var methodDef = calledMethod.ResolveMethodDef();
                        if (methodDef is not { HasReturnType: true } || !methodDef.HasParams() ||
                            methodDef.Parameters.Count != 1 ||
                            methodDef.Parameters[0].Type.FullName != "System.Int32" ||
                            !IsDecrypterMethod(methodDef))
                            continue;

                        string decrypt;
                        try { decrypt = Decrypt(method.Body.Instructions[i].GetLdcI4Value()); }
                        catch
                        {
                            if (failedSites.Add(method.Body.Instructions[i + 1]))
                                _failures++;
                            continue;
                        }

                        method.Body.Instructions[i].OpCode = OpCodes.Nop;
                        method.Body.Instructions[i + 1].OpCode = OpCodes.Ldstr;
                        method.Body.Instructions[i + 1].Operand = decrypt;
                        count++;
                        progressed = true;
                    }
                } while (progressed);

                SimpleDeobfuscator.DeobfuscateBlocks(method);
            }

            return count;
        }

        private long InlineStringsDynamically()
        {
            if ((Context.Info.NativeStub && Context.Info.NecroBit) ||
                !Context.Info.UsesReflection)
                return 0;

            long count = 0;
            var failures = 0;
            Exception firstFailure = null;
            var decrypterMethods = new HashSet<MethodDef>();
            EmbeddedResource encryptedResource = null;
            var failedSites = new HashSet<Instruction>();
            var methods = Context.Module.GetTypes()
                .SelectMany(type => (from x in type.Methods where x.HasBody && x.Body.HasInstructions select x))
                .ToArray();

            if (Environment.GetEnvironmentVariable("NE_NO_STRPATCH") != "1")
                StacktracePatcher.Patch();
            try
            {
                // NET Reactor 7.x computes each string key from the previous decrypted string's Length and buries
                // it under arithmetic, so the call argument is not a bare ldc.i4. Fold the keys to constants,
                // inline every call whose argument is now constant, and repeat: inlining one string reveals the
                // length that unlocks the next key. (6.x call sites fold on the first round, matching the old pass.)
                bool progressed;
                do
                {
                    progressed = false;
                    foreach (var method in methods)
                    {
                        progressed |= ConstantPropagation.NeutralizeFlatteningBase(method) > 0;
                        progressed |= ConstantPropagation.PropagateLocalCopies(method) > 0;
                        progressed |= ArithmeticFolder.Fold(method) > 0;
                        progressed |= ConstantPropagation.InlineSingleAssignedInts(method) > 0;
                        progressed |= ConstantPropagation.InlineStateLocals(method) > 0;
                    }

                foreach (var method in methods)
                    for (var i = 0; i + 1 < method.Body.Instructions.Count; i++)
                        try
                        {
                            if (!method.Body.Instructions[i].IsLdcI4() ||
                                !method.Body.Instructions[i + 1].OpCode.Equals(OpCodes.Call))
                                continue;

                            var methodDef = ((IMethod)method.Body.Instructions[i + 1].Operand).ResolveMethodDef();
                            if (methodDef is not {HasReturnType: true})
                                continue;

                            if (TypeEqualityComparer.Instance.Equals(method.DeclaringType, methodDef.DeclaringType))
                                continue;

                            if (methodDef.ReturnType.FullName != "System.String" &&
                                !(methodDef.DeclaringType != null &&
                                  methodDef.DeclaringType == method.DeclaringType &&
                                  methodDef.ReturnType.FullName == "System.Object"))
                                continue;

                            if (!methodDef.HasParams() || methodDef.Parameters.Count != 1 ||
                                methodDef.Parameters[0].Type.FullName != "System.Int32")
                                continue;

                            if (!methodDef.Body.Instructions.Any(x =>
                                    x.OpCode.Equals(OpCodes.Callvirt) && x.Operand.ToString()!
                                        .Contains("System.Reflection.Assembly::GetManifestResourceStream")))
                                continue;

                            var resourceName = DotNetUtils.GetCodeStrings(methodDef)
                                .FirstOrDefault(name =>
                                    Context.Assembly.GetManifestResourceNames().Any(x => x == name));

                            if (resourceName == null)
                                continue;

                            object result;
                            try
                            {
                                result = (StacktracePatcher.PatchStackTraceGetMethod.MethodToReplace =
                                        Context.Assembly.ManifestModule.ResolveMethod(
                                            (int)methodDef.ResolveMethodDef().MDToken.Raw) as MethodInfo)
                                    .Invoke(null, new object[] { method.Body.Instructions[i].GetLdcI4Value() });
                            }
                            catch (Exception ex)
                            {
                                if (failedSites.Add(method.Body.Instructions[i + 1]))
                                {
                                    failures++;
                                    firstFailure ??= ex is TargetInvocationException { InnerException: { } inner }
                                        ? inner
                                        : ex;
                                    if (Environment.GetEnvironmentVariable("NE_DEBUG_STR") == "1" && failures <= 3)
                                        Console.WriteLine($"[dbg] key={method.Body.Instructions[i].GetLdcI4Value()} method={methodDef.FullName} -> {ex}");
                                }

                                continue;
                            }

                            if (result is not string operand)
                            {
                                if (failedSites.Add(method.Body.Instructions[i + 1]))
                                    failures++;
                                continue;
                            }

                            decrypterMethods.Add(methodDef);
                            if (encryptedResource == null &&
                                DotNetUtils.GetResource(Context.Module, resourceName) is EmbeddedResource resource)
                                encryptedResource = resource;
                            method.Body.Instructions[i].OpCode = OpCodes.Nop;
                            method.Body.Instructions[i + 1].OpCode = OpCodes.Ldstr;
                            method.Body.Instructions[i + 1].Operand = operand;
                            count += 1L;
                            progressed = true;
                        }
                        catch { }
                } while (progressed);
            }
            finally { StacktracePatcher.Unpatch(); }

            // This path matches any "string X(int)" that reads a manifest resource, which can include user code.
            // Only clean up when the evidence points at exactly one decrypter and every call was inlined.
            if (decrypterMethods.Count == 1 && failures == 0 && encryptedResource != null)
            {
                Cleaner.AddMethodToBeRemoved(decrypterMethods.First());
                Cleaner.AddResourceToBeRemoved(encryptedResource);
            }
            else if (count > 0)
                Context.Logger.Warn(
                    $"Dynamic string decryption: {decrypterMethods.Count} candidate method(s), {failures} failure(s); " +
                    "decrypter method(s) and resource kept.");

            if (firstFailure != null)
                Context.Logger.Warn($"Dynamic string decryption: {failures} call(s) failed, first: " +
                                    $"{firstFailure.GetType().Name}: {firstFailure.Message}");

            return count;
        }


        private IContext Context { get; set; }
        private byte[] _key, _iv, _decryptedResource;
        private EncryptedResource _encryptedResource;
        private readonly Dictionary<MethodDef, string> _decrypterMethods = new();
        private StringDecrypterVersion _stringDecrypterVersion;
        private HashSet<int> _stringOffsets;
        private int _failures;

        private enum StringDecrypterVersion { V37, V38 }

        #region Nested Types

        public class StacktracePatcher
        {
            public static void Patch()
            {
                harmony = new Harmony(HarmonyId);
                harmony.PatchAll(Assembly.GetExecutingAssembly());
            }

            public static void Unpatch()
            {
                harmony?.UnpatchAll(HarmonyId);
                harmony = null;
                PatchStackTraceGetMethod.MethodToReplace = null;
            }

            private const string HarmonyId = "_";

            // ReSharper disable once InconsistentNaming
            private static Harmony harmony;

            [HarmonyPatch(typeof(StackFrame), "GetMethod")]
            public class PatchStackTraceGetMethod
            {
                // ReSharper disable once UnusedMember.Global
                // ReSharper disable once InconsistentNaming
                public static void Postfix(ref MethodBase __result)
                {
                    if (__result?.DeclaringType != typeof(RuntimeMethodHandle))
                        return;
                    __result = MethodToReplace ?? MethodBase.GetCurrentMethod();
                }

                public static MethodInfo MethodToReplace;
            }
        }

        #endregion
    }
}