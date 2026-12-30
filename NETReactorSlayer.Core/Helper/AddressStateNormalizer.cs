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

namespace NETReactorSlayer.Core.Helper
{
    /// <summary>
    /// NET Reactor 6.x flattening keeps the dispatcher state in a stack local and reaches it through its
    /// address, so every "state local" pass in the de4dot chain (and in <see cref="ConstantPropagation"/>)
    /// skips it: de4dot's SwitchCflowDeobfuscator only understands ldloc/stloc state. 6.5 also hides the state in
    /// a field of a dummy struct local.
    /// <para>
    /// This pass rewrites the address-taking shapes that are provably equivalent to a plain local access:
    /// </para>
    /// <code>
    /// ldloca s ; &lt;expr&gt; ; stind.i4          ->   &lt;expr&gt; ; stloc s
    /// ldloca s ; ldind.u4|ldind.i4         ->   ldloc s
    /// ldloca v ; &lt;expr&gt; ; stfld F           ->   &lt;expr&gt; ; stloc v_F
    /// ldloca v ; ldfld F                   ->   ldloc v_F
    /// ldloca v ; initobj                   ->   ldc.i4.0 ; stloc v_F
    /// </code>
    /// <para>
    /// A local is only rewritten when every one of its references has one of those shapes, so its address never
    /// escapes and the rewrite cannot change semantics. Struct locals are only touched in methods with a switch
    /// and when a single UInt32 field is all that is ever used, which leaves ordinary user structs alone.
    /// </para>
    /// </summary>
    internal static class AddressStateNormalizer
    {
        /// <summary>
        /// Normalise address-taken integer state locals in <paramref name="method"/>.
        /// Returns the number of rewritten instruction groups (assignments + dereferences).
        /// </summary>
        public static int Normalize(MethodDef method)
        {
            if (method?.Body?.Instructions == null)
                return 0;
            var body = method.Body;
            var instrs = body.Instructions;
            if (instrs.Count == 0 || !instrs.Any(x => x.OpCode.Code is Code.Ldloca or Code.Ldloca_S))
                return 0;

            // An instruction we fold into another one must not be reachable from anywhere else, otherwise the
            // path that jumps to the middle of the shape would lose the stack value the shape's first part pushes.
            var targets = new HashSet<Instruction>(instrs.SelectMany(x => x.Operand switch
            {
                Instruction target => new[] { target },
                Instruction[] switchTargets => switchTargets,
                _ => System.Array.Empty<Instruction>()
            }).Concat(body.ExceptionHandlers.SelectMany(eh => new[] { eh.TryStart, eh.TryEnd, eh.HandlerStart, eh.HandlerEnd, eh.FilterStart }).Where(x => x != null)));
            var hasSwitch = instrs.Any(x => x.OpCode.Code == Code.Switch);

            // First pass: classify every address-taken local. Anything that is not one of the shapes rejects
            // the whole local, so a half-rewritten state variable can never be produced.
            var consumers = new Dictionary<int, int>(); // index of ldloca -> index of the instruction using the address
            var fields = new Dictionary<Local, FieldDef>();
            var rejected = new HashSet<Local>();
            for (var i = 0; i < instrs.Count; i++)
            {
                if (instrs[i].GetLocal(body.Variables) is not { } local)
                    continue;
                var isStruct = local.Type.ElementType == ElementType.ValueType;
                if (instrs[i].OpCode.Code is not (Code.Ldloca or Code.Ldloca_S))
                {
                    if (isStruct)
                        rejected.Add(local); // copied as a whole
                    continue;
                }

                var consumer = FindConsumer(i);
                if (consumer < 0)
                {
                    rejected.Add(local);
                    continue;
                }

                consumers[i] = consumer;
                var code = instrs[consumer].OpCode.Code;
                if (local.Type.ElementType is ElementType.I4 or ElementType.U4)
                {
                    if (code is not (Code.Stind_I4 or Code.Ldind_I4 or Code.Ldind_U4))
                        rejected.Add(local);
                }
                else if (!isStruct || !hasSwitch)
                    rejected.Add(local);
                else if (code is Code.Stfld or Code.Ldfld)
                {
                    if (instrs[consumer].Operand is not FieldDef field || field.DeclaringType.IsExplicitLayout ||
                        field.FieldType.ElementType != ElementType.U4 ||
                        fields.TryGetValue(local, out var known) && known != field)
                        rejected.Add(local);
                    else
                        fields[local] = field;
                }
                else if (code != Code.Initobj)
                    rejected.Add(local);
            }

            var replacements = new Dictionary<Local, Local>();
            Local Replacement(Local local)
            {
                if (local.Type.ElementType != ElementType.ValueType)
                    return local;
                if (!replacements.TryGetValue(local, out var replacement))
                    replacements[local] = replacement =
                        body.Variables.Add(new Local(method.Module.CorLibTypes.UInt32));
                return replacement;
            }

            // Backwards, so that an address nested in the value expression of another one is already plain.
            // Mutate in place so the instruction objects stay identical: the dispatcher's "br" trampolines (and
            // possibly exception handlers) target the ldloca itself, and swapping in a new Instruction object
            // would leave those operands dangling.
            var count = 0;
            var folded = new HashSet<Instruction>();
            for (var i = instrs.Count - 1; i >= 0; i--)
            {
                if (!consumers.TryGetValue(i, out var consumer) ||
                    instrs[i].GetLocal(body.Variables) is not { } local || rejected.Contains(local) ||
                    local.Type.ElementType == ElementType.ValueType && !fields.ContainsKey(local))
                    continue;

                var target = Replacement(local);
                switch (instrs[consumer].OpCode.Code)
                {
                    case Code.Stind_I4:
                    case Code.Stfld:
                        instrs[i].OpCode = instrs[i + 1].OpCode;
                        instrs[i].Operand = instrs[i + 1].Operand;
                        folded.Add(instrs[i + 1]);
                        instrs[consumer].OpCode = OpCodes.Stloc;
                        instrs[consumer].Operand = target;
                        break;
                    case Code.Initobj:
                        instrs[i].OpCode = OpCodes.Ldc_I4_0;
                        instrs[i].Operand = null;
                        instrs[consumer].OpCode = OpCodes.Stloc;
                        instrs[consumer].Operand = target;
                        break;
                    default:
                        instrs[i].OpCode = OpCodes.Ldloc;
                        instrs[i].Operand = target;
                        folded.Add(instrs[consumer]);
                        break;
                }

                count++;
            }

            // Folded instructions must be gone, not nop'd: de4dot's switch deobfuscator only matches a switch
            // whose immediately preceding instruction is the state load, and a leftover nop hides it.
            if (count > 0)
            {
                var kept = instrs.Where(x => !folded.Contains(x)).ToList();
                instrs.Clear();
                foreach (var instr in kept)
                    instrs.Add(instr);
            }

            return count;

            // Index of the instruction that pops the address pushed at i, or -1 when the code in between is not
            // straight-line or uses the address in any other way.
            int FindConsumer(int i)
            {
                var depth = 1;
                for (var j = i + 1; j < instrs.Count; j++)
                {
                    var instr = instrs[j];
                    if (targets.Contains(instr) || instr.OpCode.FlowControl != FlowControl.Next)
                        return -1;
                    instr.CalculateStackUsage(false, out var pushes, out var pops);
                    if (pops < 0)
                        return -1;
                    if (depth - pops < 1)
                    {
                        var isStore = instr.OpCode.Code is Code.Stind_I4 or Code.Stfld;
                        var isDirect = instr.OpCode.Code is Code.Ldind_I4 or Code.Ldind_U4 or Code.Ldfld or Code.Initobj;
                        return isStore && depth == 2 || isDirect && j == i + 1 ? j : -1;
                    }

                    depth += pushes - pops;
                }

                return -1;
            }
        }
    }
}
