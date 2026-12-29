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
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace NETReactorSlayer.Core.Virtualization
{
    /// <summary>
    ///     Recovers the strings NET Reactor's code virtualization hides from the ordinary string decrypter.
    ///     The pool is not a plain encrypted string table: it is a <c>byte[]</c> built at run time by the VM
    ///     initialiser (which reads an embedded resource) and then read back through a
    ///     <c>string Get(int offset)</c> helper. This class rebuilds that pool statically by interpreting the
    ///     initialiser, then inlines every read.
    /// </summary>
    internal sealed class VmStringRecovery
    {
        private readonly ModuleDefMD _module;

        public VmStringRecovery(ModuleDefMD module) => _module = module;

        public int Inlined { get; private set; }

        /// <summary>Reader call sites whose key expression could not be evaluated statically.</summary>
        public int Unresolved { get; private set; }

        /// <summary>The string reader and its resource, set once their call sites have been inlined.</summary>
        public MethodDef Reader { get; private set; }

        public Resource PoolResource { get; private set; }

        public List<string> Diagnostics { get; } = new();

        public void Run()
        {
            foreach (var candidate in FindReaders())
            {
                var table = BuildTable(candidate);
                if (table == null)
                    continue;

                var count = InlineCallSites(candidate, table);
                if (count == 0)
                {
                    Diagnostics.Add(
                        $"VM string pool of {table.Length} bytes was recovered from '{candidate.ResourceName}', " +
                        $"but no call site could be resolved (first entries: {DescribePool(table)}).");
                    continue;
                }

                Inlined += count;
                Reader = candidate.Reader;
                PoolResource = _module.Resources.FirstOrDefault(x => x.Name.String == candidate.ResourceName);
                Diagnostics.Add(
                    $"VM string pool recovered from '{candidate.ResourceName}' " +
                    $"({table.Length} bytes) and inlined at {count} call site(s).");
                if (Unresolved > 0)
                    Diagnostics.Add($"{Unresolved} VM string call site(s) used a key that could not be evaluated; " +
                                    "those methods keep the original call.");
                return;
            }
        }

        private IEnumerable<ReaderCandidate> FindReaders()
        {
            foreach (var type in _module.GetTypes())
            foreach (var method in type.Methods)
            {
                if (!method.IsStatic || !method.HasBody || !method.Body.HasInstructions)
                    continue;
                if (method.MethodSig == null || method.MethodSig.Params.Count != 1 ||
                    method.MethodSig.Params[0].ElementType != ElementType.I4 ||
                    method.MethodSig.RetType.ElementType != ElementType.String)
                    continue;

                var instructions = method.Body.Instructions;
                if (!instructions.Any(x => x.Operand is IMethod called &&
                                           called.Name == "ToInt32" &&
                                           called.DeclaringType?.FullName == "System.BitConverter"))
                    continue;
                if (!instructions.Any(x => x.Operand is IMethod called &&
                                           called.Name == "GetString" &&
                                           called.DeclaringType?.FullName == "System.Text.Encoding"))
                    continue;

                var resourceName = FindResourceName(method);
                if (resourceName == null)
                    continue;

                // Some builds declare the pool as object. Running the provider shows whether it is a byte[].
                foreach (var field in instructions
                             .Where(x => x.OpCode.Code == Code.Ldsfld && x.Operand is IField)
                             .Select(x => ((IField)x.Operand).ResolveFieldDef())
                             .Where(x => x?.FieldSig?.Type is SZArraySig { Next: { ElementType: ElementType.U1 } } or
                                 { ElementType: ElementType.Object })
                             .Distinct())
                    if (FindProvider(method, field) is { } provider)
                        yield return new ReaderCandidate(method, field, provider, resourceName);
            }
        }

        /// <summary>The resource name is the literal the reader passes to GetManifestResourceStream.</summary>
        private static string FindResourceName(MethodDef reader)
        {
            var instructions = reader.Body.Instructions;
            for (var i = 1; i < instructions.Count; i++)
                if (instructions[i].Operand is IMethod called &&
                    called.Name == "GetManifestResourceStream" &&
                    instructions[i - 1].OpCode.Code == Code.Ldstr)
                    return instructions[i - 1].Operand as string;
            return null;
        }

        /// <summary>The provider is the method the reader calls that stores the pool into the table field.</summary>
        private static MethodDef FindProvider(MethodDef reader, FieldDef tableField)
        {
            foreach (var called in reader.Body.Instructions
                         .Where(x => x.Operand is IMethod)
                         .Select(x => ((IMethod)x.Operand).ResolveMethodDef())
                         .Where(x => x != null && x.HasBody && x.Body.HasInstructions))
                if (called.Body.Instructions.Any(x =>
                        x.OpCode.Code is Code.Stsfld or Code.Stfld && x.Operand is IField field &&
                        field.ResolveFieldDef() == tableField))
                    return called;
            return null;
        }

        /// <summary>Runs the (devirtualized) initialiser against the embedded resource.</summary>
        private byte[] BuildTable(ReaderCandidate candidate)
        {
            var resource = _module.Resources.OfType<EmbeddedResource>()
                .FirstOrDefault(x => x.Name.String == candidate.ResourceName);
            if (resource == null)
            {
                Diagnostics.Add($"resource '{candidate.ResourceName}' was not found.");
                return null;
            }

            byte[] data;
            try
            {
                var stream = resource.CreateReader();
                data = stream.ReadBytes((int)stream.Length);
            }
            catch (Exception ex)
            {
                Diagnostics.Add($"could not read '{candidate.ResourceName}': {ex.Message}");
                return null;
            }

            var emulator = new IlEmulator(_module);
            try
            {
                RunModuleInitializer(emulator);

                var provider = candidate.Provider;
                var instance = provider.IsStatic ? null : CreateInstance(emulator, provider.DeclaringType);
                var arguments = new object[provider.MethodSig.Params.Count];
                for (var i = 0; i < arguments.Length; i++)
                    arguments[i] = i == 0 ? new MemoryStream(data) : 0;

                emulator.Interpret(provider, instance, arguments);

                if (!emulator.Statics.TryGetValue(candidate.TableField, out var value) || value is not byte[] table)
                {
                    Diagnostics.Add($"the initialiser did not populate '{candidate.TableField.Name}'.");
                    return null;
                }

                if (table.Length == 0)
                {
                    Diagnostics.Add($"'{candidate.TableField.Name}' is empty after running the initialiser.");
                    return null;
                }

                candidate.Emulator = emulator;
                return table;
            }
            catch (Exception ex)
            {
                Diagnostics.Add($"VM string pool emulation failed ({ex.GetType().Name}): {ex.Message}");
                return null;
            }
        }

        private static void RunModuleInitializer(IlEmulator emulator)
        {
            // The "<Module>{guid}" type initializer fills the int fields the string offsets are xored
            // with (it calls into the VM once to compute them). It has no side effects we care about,
            // so a failure here is not fatal.
            var moduleTypes = emulator.Module.GetTypes()
                .Where(x => x.Name == "<Module>" || x.Name.String.StartsWith("<Module>{", StringComparison.Ordinal))
                .Select(x => x.FindStaticConstructor())
                .Where(x => x?.Body != null)
                .ToList();

            foreach (var initializer in moduleTypes)
                try
                {
                    emulator.Interpret(initializer, null, Array.Empty<object>());
                }
                catch (Exception)
                {
                    // Emulated code can also fail with plain runtime exceptions (bad cast, empty stack).
                    // A module initializer we cannot model is fine as long as the offsets are constants,
                    // which is the common case; the caller reports a failure if they were needed.
                }
        }

        private static object CreateInstance(IlEmulator emulator, TypeDef type)
        {
            var ctor = type?.FindDefaultConstructor();
            var instance = new EmulatedObject(type);
            if (ctor?.Body != null)
                emulator.Interpret(ctor, instance, Array.Empty<object>());
            return instance;
        }

        private int InlineCallSites(ReaderCandidate candidate, byte[] table)
        {
            var count = 0;
            Unresolved = 0;
            foreach (var method in _module.GetTypes().SelectMany(x => x.Methods).ToArray())
            {
                if (!method.HasBody || !method.Body.HasInstructions)
                    continue;
                var instructions = method.Body.Instructions;
                HashSet<Instruction> targets = null;
                for (var i = 1; i < instructions.Count; i++)
                {
                    if (instructions[i].OpCode.Code != Code.Call || instructions[i].Operand is not IMethod called ||
                        called.ResolveMethodDef() != candidate.Reader)
                        continue;

                    if (IsForwarder(instructions))
                        continue;

                    // A jump into the expression or to the call brings a different key along.
                    var start = FindExpressionStart(instructions, i);
                    targets ??= new HashSet<Instruction>(instructions.SelectMany(x => x.Operand switch
                    {
                        Instruction target => new[] { target },
                        IList<Instruction> list => list,
                        _ => Array.Empty<Instruction>()
                    }));
                    if (Enumerable.Range(start + 1, i - start).Any(j => targets.Contains(instructions[j])) ||
                        !TryEvaluateArgument(instructions, start, i, candidate, out var offset))
                    {
                        Unresolved++;
                        continue;
                    }

                    var text = ResolveString(candidate, table, offset);
                    if (text == null)
                    {
                        Unresolved++;
                        continue;
                    }

                    // Replace the argument expression and the call with a single ldstr.
                    for (var j = start; j < i; j++)
                    {
                        instructions[j].OpCode = OpCodes.Nop;
                        instructions[j].Operand = null;
                    }

                    instructions[i].OpCode = OpCodes.Ldstr;
                    instructions[i].Operand = text;
                    count++;
                }
            }

            return count;
        }

        /// <summary>"return Reader(argument);": a leftover wrapper whose own calls were inlined earlier.</summary>
        private static bool IsForwarder(IList<Instruction> instructions)
        {
            var code = instructions.Where(x => x.OpCode.Code != Code.Nop).ToList();
            return code.Count == 3 && code[0].IsLdarg() && code[2].OpCode.Code == Code.Ret;
        }

        /// <summary>Evaluates the integer argument of the reader call.</summary>
        private static bool TryEvaluateArgument(IList<Instruction> instructions, int start, int callIndex,
            ReaderCandidate candidate, out int value)
        {
            value = 0;
            var stack = new Stack<object>();

            for (var i = start; i < callIndex; i++)
            {
                var instruction = instructions[i];
                switch (instruction.OpCode.Code)
                {
                    case Code.Ldc_I4:
                        stack.Push((int)instruction.Operand);
                        break;
                    case Code.Ldc_I4_S:
                        stack.Push((int)(sbyte)instruction.Operand);
                        break;
                    case Code.Ldc_I4_0:
                    case Code.Ldc_I4_1:
                    case Code.Ldc_I4_2:
                    case Code.Ldc_I4_3:
                    case Code.Ldc_I4_4:
                    case Code.Ldc_I4_5:
                    case Code.Ldc_I4_6:
                    case Code.Ldc_I4_7:
                    case Code.Ldc_I4_8:
                        stack.Push((int)(instruction.OpCode.Code - Code.Ldc_I4_0));
                        break;
                    case Code.Ldc_I4_M1:
                        stack.Push(-1);
                        break;
                    case Code.Ldsfld:
                    {
                        if (instruction.Operand is not IField field)
                            return false;
                        var fieldDef = field.ResolveFieldDef();
                        if (fieldDef == null || candidate.Emulator == null ||
                            !candidate.Emulator.Statics.TryGetValue(fieldDef, out var staticValue) ||
                            staticValue == null)
                            return false;
                        if (!IsInteger(staticValue) && staticValue is not EmulatedObject)
                            return false;
                        stack.Push(staticValue);
                        break;
                    }
                    case Code.Ldfld:
                    {
                        if (instruction.Operand is not IField field || stack.Count == 0)
                            return false;
                        var fieldDef = field.ResolveFieldDef();
                        if (stack.Pop() is not EmulatedObject instance || fieldDef == null ||
                            !instance.Fields.TryGetValue(fieldDef, out var fieldValue) || !IsInteger(fieldValue))
                            return false;
                        stack.Push(fieldValue);
                        break;
                    }
                    case Code.Xor:
                    case Code.Add:
                    case Code.Sub:
                    case Code.Mul:
                    case Code.Div:
                    case Code.Rem:
                    case Code.And:
                    case Code.Or:
                    case Code.Shl:
                    case Code.Shr:
                    {
                        if (stack.Count < 2 || !IsInteger(stack.Peek()))
                            return false;
                        var rightValue = stack.Pop();
                        if (!IsInteger(stack.Peek()))
                            return false;
                        var leftValue = stack.Pop();
                        var right = ToInt64(rightValue);
                        var left = ToInt64(leftValue);
                        var isShift = instruction.OpCode.Code is Code.Shl or Code.Shr;
                        if (instruction.OpCode.Code is Code.Div or Code.Rem && right is 0 or -1)
                            return false;
                        var result = instruction.OpCode.Code switch
                        {
                            Code.Xor => left ^ right,
                            Code.Add => unchecked(left + right),
                            Code.Sub => unchecked(left - right),
                            Code.Mul => unchecked(left * right),
                            Code.Div => left / right,
                            Code.Rem => left % right,
                            Code.And => left & right,
                            Code.Or => left | right,
                            Code.Shl => leftValue is long ? left << (int)right : (int)left << (int)right,
                            _ => leftValue is long ? left >> (int)right : (int)left >> (int)right
                        };
                        // 32-bit unless an operand is 64-bit, as in IL: the wrap-around is part of the key.
                        if (leftValue is long || rightValue is long && !isShift)
                            stack.Push(result);
                        else
                            stack.Push(unchecked((int)result));
                        break;
                    }
                    case Code.Conv_I4:
                    case Code.Conv_I8:
                    case Code.Conv_U4:
                    case Code.Neg:
                    case Code.Not:
                    {
                        if (stack.Count == 0 || !IsInteger(stack.Peek()))
                            return false;
                        var operand = stack.Pop();
                        var wide = ToInt64(operand);
                        if (instruction.OpCode.Code == Code.Neg)
                            wide = unchecked(-wide);
                        else if (instruction.OpCode.Code == Code.Not)
                            wide = ~wide;
                        if (instruction.OpCode.Code == Code.Conv_I8 ||
                            operand is long && instruction.OpCode.Code is Code.Neg or Code.Not)
                            stack.Push(wide);
                        else
                            stack.Push(unchecked((int)wide));
                        break;
                    }
                    default:
                        return false;
                }
            }

            if (stack.Count != 1 || !IsInteger(stack.Peek()))
                return false;
            value = unchecked((int)ToInt64(stack.Pop()));
            return true;
        }

        private static bool IsInteger(object value) => value is int or long or uint or bool;

        private static long ToInt64(object value) => value switch
        {
            int i => i,
            long l => l,
            uint u => unchecked((int)u),
            _ => (bool)value ? 1 : 0
        };

        /// <summary>
        ///     Walks back from the reader call tracking how many stack values are still unaccounted for, so
        ///     the start of the argument expression is found even when the call is itself an argument to
        ///     another call (for example an object initialisation helper).
        /// </summary>
        private static int FindExpressionStart(IList<Instruction> instructions, int callIndex)
        {
            var need = 1;
            var i = callIndex - 1;
            for (; i >= 0 && need > 0; i--)
            {
                switch (instructions[i].OpCode.Code)
                {
                    case Code.Ldc_I4:
                    case Code.Ldc_I4_S:
                    case Code.Ldc_I4_0:
                    case Code.Ldc_I4_1:
                    case Code.Ldc_I4_2:
                    case Code.Ldc_I4_3:
                    case Code.Ldc_I4_4:
                    case Code.Ldc_I4_5:
                    case Code.Ldc_I4_6:
                    case Code.Ldc_I4_7:
                    case Code.Ldc_I4_8:
                    case Code.Ldc_I4_M1:
                    case Code.Ldsfld:
                        need--;
                        break;
                    case Code.Ldfld:
                        // pops the instance and pushes the field value: net zero
                        break;
                    case Code.Xor:
                    case Code.Add:
                    case Code.Sub:
                    case Code.Mul:
                    case Code.Div:
                    case Code.Rem:
                    case Code.And:
                    case Code.Or:
                    case Code.Shl:
                    case Code.Shr:
                        need++;
                        break;
                    case Code.Conv_I4:
                    case Code.Conv_I8:
                    case Code.Conv_U4:
                    case Code.Neg:
                    case Code.Not:
                        break;
                    default:
                        return callIndex;
                }
            }

            return need == 0 ? i + 1 : callIndex;
        }

        /// <summary>
        ///     Resolves one entry of the pool. The reader itself is executed when possible (so unusual
        ///     layouts are handled); a plain length-prefixed UTF-16 read is used as a fallback, and for the
        ///     rest of the pool once the first reads have shown that both give the same text. Executing the
        ///     reader needs a fresh copy of the pool, which is far too slow for 100,000 call sites.
        /// </summary>
        private string ResolveString(ReaderCandidate candidate, byte[] table, int offset)
        {
            var direct = ReadDirect(table, offset);
            if (candidate.Emulator != null && (direct == null || _readerChecks < ReaderChecks))
                try
                {
                    // The reader caches results inside the pool, so hand it a fresh copy every time.
                    candidate.Emulator.SetStatic(candidate.TableField, (byte[])table.Clone());
                    if (candidate.Emulator.Interpret(candidate.Reader, null, offset) is string text)
                    {
                        _readerChecks = text == direct ? _readerChecks + 1 : int.MinValue;
                        return text;
                    }
                }
                catch (Exception)
                {
                    // fall through to the direct read; one bad call site must not abort the others
                    _readerChecks++;
                }

            return direct;
        }

        private const int ReaderChecks = 16;
        private int _readerChecks;

        private static string ReadDirect(byte[] table, int offset)
        {
            try
            {
                if (offset < 0 || offset + 4 > table.Length)
                    return null;
                var length = BitConverter.ToInt32(table, offset);
                if (length < 0 || length % 2 != 0 || offset + 4 + length > table.Length)
                    return null;
                return System.Text.Encoding.Unicode.GetString(table, offset + 4, length);
            }
            catch
            {
                return null;
            }
        }

        private static string DescribePool(byte[] table)
        {
            var parts = new List<string>();
            for (var offset = 0; offset + 4 <= table.Length && parts.Count < 4;)
            {
                var length = BitConverter.ToInt32(table, offset);
                if (length < 0 || length % 2 != 0 || offset + 4 + length > table.Length)
                    break;
                parts.Add(System.Text.Encoding.Unicode.GetString(table, offset + 4, length));
                offset += 4 + length;
            }

            return parts.Count == 0 ? "<none>" : string.Join(" | ", parts);
        }

        private sealed class ReaderCandidate
        {
            public ReaderCandidate(MethodDef reader, FieldDef tableField, MethodDef provider, string resourceName)
            {
                Reader = reader;
                TableField = tableField;
                Provider = provider;
                ResourceName = resourceName;
            }

            public MethodDef Reader { get; }
            public FieldDef TableField { get; }
            public MethodDef Provider { get; }
            public string ResourceName { get; }
            public IlEmulator Emulator { get; set; }
        }
    }
}
