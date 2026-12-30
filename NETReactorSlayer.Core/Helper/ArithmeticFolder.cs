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
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace NETReactorSlayer.Core.Helper
{
    /// <summary>
    /// Peephole constant folding for the integer arithmetic NET Reactor 7.x sprays over its control flow and
    /// string keys. de4dot's cflow emulator folds most of it, but it treats method arguments as unknown, so a
    /// dispatcher whose state is seeded from an argument-based opaque predicate never collapses. Three idioms
    /// are folded here so the rest cascades:
    /// <list type="bullet">
    /// <item><c>ldc.i4 A ; ldc.i4 B ; &lt;binop&gt;</c> -> <c>ldc.i4 (A op B)</c></item>
    /// <item><c>ldc.i4 A ; &lt;neg|not|conv.i4|conv.u4&gt;</c> -> <c>ldc.i4 (op A)</c></item>
    /// <item>the <c>(x != null) ^ (x is T)</c> opaque predicate (always 0) -> <c>ldc.i4.0</c></item>
    /// <item><c>ldstr S ; [dup ;] callvirt string::get_Length</c> -> <c>ldc.i4 S.Length</c></item>
    /// </list>
    /// Only instructions that are provably interior to a straight-line expression are removed (an instruction
    /// that is a branch target or an exception-handler boundary is never deleted), so flattening the arithmetic
    /// can never change which code runs. Everything is 32-bit; an <c>ldc.i8</c> run is left alone.
    /// </summary>
    internal static class ArithmeticFolder
    {
        /// <summary>Folds <paramref name="method"/> to a fixpoint. Returns the number of rewrites performed.</summary>
        public static int Fold(MethodDef method)
        {
            if (method?.Body?.Instructions == null || method.Body.Instructions.Count == 0)
                return 0;

            // Folding only ever deletes instructions that are not targets, so the set stays valid throughout.
            var body = method.Body;
            var targets = CollectTargets(body);
            var total = 0;
            int changed;
            do
            {
                changed = FoldOpaquePredicate(body, targets) + FoldStringLength(body, targets) +
                          FoldIdentity(body, targets) + FoldUnary(body, targets) + FoldBinary(body, targets);
                total += changed;
            } while (changed > 0);

            return total;
        }

        private static HashSet<Instruction> CollectTargets(CilBody body)
        {
            var targets = new HashSet<Instruction>(body.Instructions.SelectMany(x => x.Operand switch
            {
                Instruction t => new[] { t },
                Instruction[] ts => ts,
                _ => System.Array.Empty<Instruction>()
            }));
            foreach (var eh in body.ExceptionHandlers)
                foreach (var boundary in new[] { eh.TryStart, eh.TryEnd, eh.HandlerStart, eh.HandlerEnd, eh.FilterStart })
                    if (boundary != null)
                        targets.Add(boundary);
            return targets;
        }

        private static int FoldBinary(CilBody body, HashSet<Instruction> targets)
        {
            var instrs = body.Instructions;
            var count = 0;
            for (var i = 0; i + 2 < instrs.Count; i++)
            {
                if (!instrs[i].IsLdcI4() || !instrs[i + 1].IsLdcI4())
                    continue;
                if (targets.Contains(instrs[i + 1]) || targets.Contains(instrs[i + 2]))
                    continue;
                if (!TryBinary(instrs[i + 2].OpCode.Code, instrs[i].GetLdcI4Value(), instrs[i + 1].GetLdcI4Value(),
                        out var result))
                    continue;

                SetLdcI4(instrs[i], result);
                instrs.RemoveAt(i + 2);
                instrs.RemoveAt(i + 1);
                count++;
                i = Math.Max(-1, i - 3);
            }

            return count;
        }

        /// <summary>
        /// <c>a ; ldc.i4 0 ; (add|sub|xor|or) -> a</c>. The identity holds whatever <c>a</c> is, so this removes the
        /// cancelled invariant masks left behind once a flattening base is set to 0. Only the literal <c>ldc.i4 0</c>
        /// and its operator are deleted, never <c>a</c>, so nothing with a side effect is dropped.
        /// </summary>
        private static int FoldIdentity(CilBody body, HashSet<Instruction> targets)
        {
            var instrs = body.Instructions;
            var count = 0;
            for (var i = 0; i + 1 < instrs.Count; i++)
            {
                if (!instrs[i].IsLdcI4() || instrs[i].GetLdcI4Value() != 0)
                    continue;
                if (instrs[i + 1].OpCode.Code is not (Code.Add or Code.Sub or Code.Xor or Code.Or))
                    continue;
                if (targets.Contains(instrs[i]) || targets.Contains(instrs[i + 1]))
                    continue;

                instrs.RemoveAt(i + 1);
                instrs.RemoveAt(i);
                count++;
                i = Math.Max(-1, i - 3);
            }

            return count;
        }

        private static int FoldUnary(CilBody body, HashSet<Instruction> targets)
        {
            var instrs = body.Instructions;
            var count = 0;
            for (var i = 0; i + 1 < instrs.Count; i++)
            {
                if (!instrs[i].IsLdcI4() || targets.Contains(instrs[i + 1]))
                    continue;
                if (!TryUnary(instrs[i + 1].OpCode.Code, instrs[i].GetLdcI4Value(), out var result))
                    continue;

                SetLdcI4(instrs[i], result);
                instrs.RemoveAt(i + 1);
                count++;
                i = Math.Max(-1, i - 3);
            }

            return count;
        }

        /// <summary>
        /// <c>(x != null) ^ ((x as T) != null)</c>. Because the operand is already declared as T, the two tests
        /// are identical, so the result is 0 for every value of x. Matched structurally and guarded by an exact
        /// type match, which keeps it sound without any type-hierarchy analysis.
        /// </summary>
        private static int FoldOpaquePredicate(CilBody body, HashSet<Instruction> targets)
        {
            var instrs = body.Instructions;
            var count = 0;
            for (var i = 0; i + 7 < instrs.Count; i++)
            {
                // ldX A ; ldnull ; cgt.un ; ldX A ; isinst T ; ldnull ; cgt.un ; xor
                if (!IsLoad(instrs[i], out var operandA) ||
                    instrs[i + 1].OpCode.Code != Code.Ldnull || instrs[i + 2].OpCode.Code != Code.Cgt_Un ||
                    !IsLoad(instrs[i + 3], out var operandB) || !ReferenceEquals(operandA, operandB) ||
                    instrs[i + 4].OpCode.Code != Code.Isinst ||
                    instrs[i + 5].OpCode.Code != Code.Ldnull || instrs[i + 6].OpCode.Code != Code.Cgt_Un ||
                    instrs[i + 7].OpCode.Code != Code.Xor)
                    continue;
                if (instrs[i + 4].Operand is not ITypeDefOrRef isinstType ||
                    LoadedType(operandA)?.FullName != isinstType.FullName)
                    continue;
                if (Enumerable.Range(i + 1, 7).Any(j => targets.Contains(instrs[j])))
                    continue;

                SetLdcI4(instrs[i], 0);
                for (var j = 0; j < 7; j++)
                    instrs.RemoveAt(i + 1);
                count++;
                i = Math.Max(-1, i - 3);
            }

            return count;
        }

        private static int FoldStringLength(CilBody body, HashSet<Instruction> targets)
        {
            var instrs = body.Instructions;
            var count = 0;
            for (var i = 0; i + 1 < instrs.Count; i++)
            {
                if (instrs[i].OpCode.Code != Code.Ldstr || instrs[i].Operand is not string text)
                    continue;

                // ldstr S ; dup ; callvirt get_Length  (S is kept for a later use, the length goes to the stack)
                if (i + 2 < instrs.Count && instrs[i + 1].OpCode.Code == Code.Dup &&
                    IsGetLength(instrs[i + 2]) && !targets.Contains(instrs[i + 1]) && !targets.Contains(instrs[i + 2]))
                {
                    SetLdcI4(instrs[i + 1], text.Length);
                    instrs.RemoveAt(i + 2);
                    count++;
                    i = Math.Max(-1, i - 3);
                    continue;
                }

                // ldstr S ; callvirt get_Length  (S is consumed by the call)
                if (IsGetLength(instrs[i + 1]) && !targets.Contains(instrs[i + 1]))
                {
                    SetLdcI4(instrs[i], text.Length);
                    instrs.RemoveAt(i + 1);
                    count++;
                    i = Math.Max(-1, i - 3);
                    continue;
                }
            }

            return count;
        }

        private static bool IsGetLength(Instruction instr) =>
            instr.OpCode.Code is Code.Callvirt or Code.Call && instr.Operand is IMethod m &&
            m.Name == "get_Length" && m.DeclaringType?.FullName == "System.String";

        private static bool IsLoad(Instruction instr, out object operand)
        {
            operand = instr.OpCode.Code switch
            {
                Code.Ldarg or Code.Ldarg_S or Code.Ldloc or Code.Ldloc_S => instr.Operand,
                _ => null
            };
            return operand != null;
        }

        private static TypeSig LoadedType(object operand) => operand switch
        {
            Parameter parameter => parameter.Type,
            Local local => local.Type,
            _ => null
        };

        private static bool TryBinary(Code code, int a, int b, out int result)
        {
            result = 0;
            switch (code)
            {
                case Code.Add: result = unchecked(a + b); return true;
                case Code.Sub: result = unchecked(a - b); return true;
                case Code.Mul: result = unchecked(a * b); return true;
                case Code.Xor: result = a ^ b; return true;
                case Code.And: result = a & b; return true;
                case Code.Or: result = a | b; return true;
                case Code.Shl: result = unchecked(a << (b & 31)); return true;
                case Code.Shr: result = a >> (b & 31); return true;
                case Code.Shr_Un: result = unchecked((int)((uint)a >> (b & 31))); return true;
                case Code.Div when b != 0 && !(a == int.MinValue && b == -1): result = a / b; return true;
                case Code.Div_Un when b != 0: result = unchecked((int)((uint)a / (uint)b)); return true;
                case Code.Rem when b != 0 && !(a == int.MinValue && b == -1): result = a % b; return true;
                case Code.Rem_Un when b != 0: result = unchecked((int)((uint)a % (uint)b)); return true;
                default: return false;
            }
        }

        private static bool TryUnary(Code code, int a, out int result)
        {
            result = 0;
            switch (code)
            {
                case Code.Neg: result = unchecked(-a); return true;
                case Code.Not: result = ~a; return true;
                case Code.Conv_I4:
                case Code.Conv_U4: result = a; return true;
                default: return false;
            }
        }

        private static void SetLdcI4(Instruction instr, int value)
        {
            instr.OpCode = OpCodes.Ldc_I4;
            instr.Operand = value;
        }
    }
}
