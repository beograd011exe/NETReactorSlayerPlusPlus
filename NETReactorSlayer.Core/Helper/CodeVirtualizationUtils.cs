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

using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Virtualization;

namespace NETReactorSlayer.Core.Helper
{
    internal class CodeVirtualizationUtils
    {
        // NE's VM wraps each real method as a stub whose whole body is a call to one dispatcher entry:
        //   object[] Entry(int methodIndex, object[] args, object instance)
        // The real body runs as encrypted VM bytecode, so the method can't be decompiled; this finds the
        // dispatcher and lists the stubs that call it, with the VM index each passes, so the analyst sees
        // exactly which methods are still virtualized and where they went.
        public static MethodDef FindVmEntry(IContext context)
        {
            // The signature alone could be the application's own; the dispatcher is the one with the most callers.
            // An assembly with a single virtualized method has a dispatcher with a single caller.
            MethodDef best = null;
            var bestCallers = 0;
            foreach (var method in context.Module.GetTypes().SelectMany(t => t.Methods))
                if (method.IsStatic && method.MethodSig != null && method.MethodSig.Params.Count == 3 &&
                    method.MethodSig.RetType.FullName == "System.Object[]" &&
                    method.MethodSig.Params[0].FullName == "System.Int32" &&
                    // NE passes the stub's arguments as an object[] ("IncludeSpec(int, object[], object)"),
                    // but a few builds declare the same slot as System.Object. Accept both shapes.
                    (method.MethodSig.Params[1].FullName == "System.Object" ||
                     method.MethodSig.Params[1].FullName == "System.Object[]") &&
                    method.MethodSig.Params[2].FullName == "System.Object" &&
                    CallersOf(context, method).Count() is var callers && callers > bestCallers)
                {
                    best = method;
                    bestCallers = callers;
                }

            return best;
        }

        /// <summary>
        ///     Instance methods of structs go through a generic sibling of the entry that hands the changed
        ///     instance back: <c>object[] Entry&lt;T&gt;(int methodIndex, object[] args, ref T instance)</c>.
        /// </summary>
        private static bool IsVmEntry(MethodDef method, MethodDef vmEntry) =>
            method != null && (method == vmEntry ||
                               method.DeclaringType == vmEntry.DeclaringType && method.IsStatic &&
                               method.GenericParameters.Count == 1 && method.MethodSig.Params.Count == 3 &&
                               method.MethodSig.RetType.FullName == "System.Object[]" &&
                               method.MethodSig.Params[0].ElementType == ElementType.I4 &&
                               method.MethodSig.Params[2].IsByRef);

        public static List<KeyValuePair<MethodDef, int>> GetVirtualizedStubs(IContext context, MethodDef vmEntry)
        {
            var result = new List<KeyValuePair<MethodDef, int>>();
            if (vmEntry == null)
                return result;
            foreach (var method in context.Module.GetTypes()
                         .SelectMany(t => t.Methods.Where(x => x.HasBody && x.Body.HasInstructions)))
            {
                if (IsVmEntry(method, vmEntry))
                    continue;
                var instrs = method.Body.Instructions;
                for (var i = 0; i < instrs.Count; i++)
                {
                    if (instrs[i].OpCode.Code != Code.Call ||
                        instrs[i].Operand is not IMethod called ||
                        !IsVmEntry(called.ResolveMethodDef(), vmEntry))
                        continue;
                    var index = -1;
                    for (var j = i - 1; j >= 0; j--)
                        if (instrs[j].IsLdcI4())
                        {
                            index = instrs[j].GetLdcI4Value();
                            break;
                        }

                    result.Add(new KeyValuePair<MethodDef, int>(method, index));
                    break;
                }
            }

            return result;
        }

        /// <summary>
        ///     Methods that VM bytecode refers to by token. No IL shows these references, so a stage that deletes
        ///     "unused" methods before the stubs are devirtualized has to leave them alone.
        /// </summary>
        public static HashSet<MethodDef> GetMethodsUsedByVm(IContext context)
        {
            var result = new HashSet<MethodDef>();
            if (context.Info.Profile.StackVmMethodsRestored > 0)
                return result;
            foreach (var resource in context.Module.Resources.OfType<EmbeddedResource>())
            {
                if (!VmModule.TryParse(resource.CreateReader().ToArray(), out var vm, out _))
                    continue;
                foreach (var operand in vm.Methods.SelectMany(x => x.Instructions).Select(x => x.Operand).OfType<int>())
                    // Opcode meanings are not known yet; a constant that looks like a token only keeps a method.
                    if (operand >> 24 == 0x06 && context.Module.ResolveToken((uint)operand) is MethodDef method)
                        result.Add(method);
            }

            return result;
        }

        private static IEnumerable<MethodDef> CallersOf(IContext context, MethodDef target) =>
            context.Module.GetTypes().SelectMany(t => t.Methods)
                .Where(m => m != target && m.HasBody && m.Body.HasInstructions &&
                            m.Body.Instructions.Any(x => x.Operand is IMethod im && im.ResolveMethodDef() == target));

        /// <summary>Breadth-first walk over the methods called by <paramref name="root" />, up to a depth limit.</summary>
        public static IEnumerable<MethodDef> GetCallGraph(MethodDef root, int depth)
        {
            var seen = new HashSet<MethodDef> { root };
            var queue = new Queue<(MethodDef Method, int Depth)>();
            queue.Enqueue((root, 0));
            while (queue.Count > 0)
            {
                var (method, currentDepth) = queue.Dequeue();
                yield return method;
                if (currentDepth >= depth || !method.HasBody || !method.Body.HasInstructions)
                    continue;

                foreach (var called in method.Body.Instructions
                             .Where(x => x.Operand is IMethod)
                             .Select(x => ((IMethod)x.Operand).ResolveMethodDef())
                             .Where(x => x != null && x.HasBody && x.Body.HasInstructions))
                    if (seen.Add(called))
                        queue.Enqueue((called, currentDepth + 1));
            }
        }

        public static bool Detect(IContext context)
        {
            var array = new[]
            {
                "System.String",
                "System.Byte",
                "System.SByte",
                "System.Int16",
                "System.UInt16",
                "System.Int32",
                "System.UInt32",
                "System.Int64",
                "System.UInt64",
                "System.Single",
                "System.Double",
                "System.Boolean",
                "System.IntPtr",
                "System.UIntPtr",
                "System.Char"
            };

            foreach (var method in context.Module.GetTypes()
                         .SelectMany(type => type.Methods.Where(x => x.HasBody && x.Body.HasInstructions)))
                try
                {
                    if (method.Body.Instructions.Count(x => x.OpCode.Equals(OpCodes.Switch)) != 2)
                        continue;
                    if (method.Body.Instructions.Count(x => x.OpCode.Equals(OpCodes.Ldtoken)) < 15)
                        continue;
                    var operands = method.Body.Instructions
                        .Where(x => x.OpCode.Equals(OpCodes.Ldtoken) && x.Operand != null)
                        .Select(x => x.Operand.ToString()).ToList();
                    if (array.Any(item => !operands.Contains(item)))
                        continue;

                    return true;
                }
                catch { }

            return false;
        }
    }
}