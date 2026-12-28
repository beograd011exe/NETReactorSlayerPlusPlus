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
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Virtualization.RegVm;

namespace NETReactorSlayer.Core.Stages
{
    /// <summary>
    ///     Devirtualizes NET Reactor 7.7.2's register-based VM (the one driven by
    ///     <c>Class34.smethod_25(int, object[], int[], object)</c> / <c>Class28.smethod_3</c> in the renamed
    ///     sample). Unlike the 6.x stack VM handled by <see cref="CodeVirtualization" />, this VM keeps its
    ///     program in an encrypted embedded resource that only the protected assembly's own loader can decode.
    ///     The stage therefore lets the loader run (type initializers), dumps every VM context object through
    ///     reflection, decodes the per-instruction keystream offline and translates each program back to IL.
    ///     Requires the dynamic path (skipped under <c>--static-only</c>).
    /// </summary>
    internal class RegisterVmDevirtualizer : IStage
    {
        public static int RestoredMethods { get; private set; }
        public static int FailedMethods { get; private set; }

        public void Run(IContext context)
        {
            try
            {
                RunInternal(context);
            }
            catch (Exception ex)
            {
                context.Logger.Error($"Register-VM devirtualization failed ({ex.GetType().Name}): {ex.Message}");
            }
        }

        private static void RunInternal(IContext context)
        {
            var module = context.Module;
            var assembly = context.Assembly;
            if (module == null || assembly == null || context.Options.StaticOnly)
                return;
            if (Environment.GetEnvironmentVariable("NE_SKIP_REGVM") == "1")
                return;

            var dispatchers = module.GetTypes()
                .Where(t => t.Fields.Any(f => f.IsStatic && IsIntPtrArray(f.FieldType)))
                .ToList();
            if (dispatchers.Count == 0)
                return;

            var programs = RegVmLoader.Load(module, assembly, msg => context.Logger.Warn(msg));
            if (programs.Count == 0)
                return;

            var dispatcherSet = new HashSet<TypeDef>(dispatchers);
            var restored = 0;
            var failed = new List<string>();
            var profile = context.Info.Profile;
            profile.RegisterVmDetected = true;
            profile.RegisterVmPrograms = programs.Count;

            foreach (var type in module.GetTypes())
            foreach (var method in type.Methods.ToList())
            {
                if (!method.HasBody)
                    continue;
                var id = FindVmId(method, dispatcherSet, programs);
                if (id < 0)
                    continue;

                try
                {
                    var program = programs[id];
                    var decoded = RegVmDecoder.Decode(program, null);
                    string operandOrder = null;
                    if (program.PlainInsns != null)
                    {
                        // The plaintext semantic stream keeps operands in declaration order; the encoded stream
                        // scrambles which operand slot holds A/B/C/D. The scramble is per protected build, so
                        // find the permutation (semantic position -> encoded slot) that matches the plain stream.
                        var perms = new[]
                        {
                            new[] { 0, 1, 2, 3 }, new[] { 0, 1, 3, 2 }, new[] { 0, 2, 1, 3 }, new[] { 0, 2, 3, 1 },
                            new[] { 0, 3, 1, 2 }, new[] { 0, 3, 2, 1 }, new[] { 1, 0, 2, 3 }, new[] { 1, 0, 3, 2 },
                            new[] { 1, 2, 0, 3 }, new[] { 1, 2, 3, 0 }, new[] { 1, 3, 0, 2 }, new[] { 1, 3, 2, 0 },
                            new[] { 2, 0, 1, 3 }, new[] { 2, 0, 3, 1 }, new[] { 2, 1, 0, 3 }, new[] { 2, 1, 3, 0 },
                            new[] { 2, 3, 0, 1 }, new[] { 2, 3, 1, 0 }, new[] { 3, 0, 1, 2 }, new[] { 3, 0, 2, 1 },
                            new[] { 3, 1, 0, 2 }, new[] { 3, 1, 2, 0 }, new[] { 3, 2, 0, 1 }, new[] { 3, 2, 1, 0 }
                        };
                        int[] best = null;
                        var bestScore = -1;
                        foreach (var perm in perms)
                        {
                            var score = 0;
                            for (var i = 0; i < program.Insns.Length; i++)
                            {
                                var pi = program.PlainInsns[i];
                                var ins = program.Insns[i];
                                var e = new[] { ins.A, ins.B, ins.C, ins.D };
                                if (pi.A == e[perm[0]] && pi.B == e[perm[1]] && pi.C == e[perm[2]] && pi.D == e[perm[3]])
                                    score++;
                            }

                            if (score > bestScore)
                            {
                                bestScore = score;
                                best = perm;
                            }
                        }

                        if (Environment.GetEnvironmentVariable("NE_DEBUG_VM") == "2")
                            Console.WriteLine($"  [perm {id}] best=[{string.Join(",", best)}] score={bestScore}/{program.Insns.Length}");
                        var isIdentity = best[0] == 0 && best[1] == 1 && best[2] == 2 && best[3] == 3;
                        // An identity permutation can mean either an older runtime copy (plain opcode values
                        // are handler numbers, profiles D/E) or a newer one (plain opcodes are semantic Enum1
                        // values, e.g. the 7.7.5 string-decrypter VM). Decide by consensus: does the semantic
                        // map agree with the per-build handler map on the same instructions?
                        var semanticAgrees = 0;
                        for (var i = 0; i < program.Insns.Length; i++)
                        {
                            var op = program.PlainInsns[i].Op;
                            if (op < 0 || op >= RegVmRoleMap.Semantic.Length)
                                continue;
                            var handler = program.Insns[i].Handler;
                            var mapped = RegVmRoleMap.ProfileD[handler] != RegVmRole.None
                                ? RegVmRoleMap.ProfileD[handler]
                                : RegVmRoleMap.ProfileE[handler];
                            if (mapped != RegVmRole.None && mapped == RegVmRoleMap.Semantic[op])
                                semanticAgrees++;
                        }
                        var semanticCovered = program.PlainInsns.All(x =>
                            x.Op >= 0 && x.Op < RegVmRoleMap.Semantic.Length &&
                            RegVmRoleMap.Semantic[x.Op] != RegVmRole.None);
                        var handlerMapsCover = program.Insns.All(x =>
                            RegVmRoleMap.ProfileD[x.Handler] != RegVmRole.None ||
                            RegVmRoleMap.ProfileE[x.Handler] != RegVmRole.None);
                        // Use the semantic map when the handler-number maps cannot cover this runtime copy
                        // (e.g. 7.7.5 string-decrypter VM), or when the two maps agree on most instructions.
                        var useSemantic = !isIdentity || !handlerMapsCover;
                        if (Environment.GetEnvironmentVariable("NE_DEBUG_VM") == "2" && isIdentity)
                            Console.WriteLine($"  [identity {id}] semanticAgrees={semanticAgrees}/{program.Insns.Length} covered={semanticCovered} handlerMaps={handlerMapsCover} useSemantic={useSemantic}");
                        if (bestScore * 2 >= program.Insns.Length && useSemantic)
                        {
                            operandOrder = string.Concat(best.Select(b => "ABCD"[b]));
                            for (var i = 0; i < program.Insns.Length; i++)
                            {
                                var pi = program.PlainInsns[i];
                                var ins = program.Insns[i];
                                ins.Op = ins.Handler = pi.Op;
                                var e = new[] { ins.A, ins.B, ins.C, ins.D };
                                ins.A = e[best[0]];
                                ins.B = e[best[1]];
                                ins.C = e[best[2]];
                                ins.D = e[best[3]];
                            }
                        }
                        else
                        {
                            // Older builds (profile D/E) keep the plain stream in the same order as the encoded
                            // stream; their opcode numbering differs from the semantic Enum1 map, so keep the
                            // per-build handler-number maps and the decoded operands.
                            program.PlainInsns = null;
                        }
                    }
                    var vmProfile = RegVmRoleMap.Match(program);
                    if (vmProfile == null)
                        throw new InvalidOperationException(
                            "no known handler map covers this VM runtime copy." +
                            (Environment.GetEnvironmentVariable("NE_DEBUG_VM") == "1"
                                ? $" (plain={(program.PlainInsns != null)} insns={program.Insns.Length} kinds=[{string.Join(",", program.ArgKinds ?? new int[0])}])"
                                : ""));
                    var roles = vmProfile.Roles;
                    if (vmProfile.Semantic)
                    {
                        profile.RegisterVmKind = "semantic";
                        if (operandOrder != null)
                            profile.RegisterVmOperandOrder = operandOrder;
                    }
                    else
                    {
                        profile.RegisterVmKind = vmProfile.Kind;
                    }
                    RegVmDecoder.DecodeControl(program, decoded, roles, roles == RegVmRoleMap.ProfileE);
                    if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NE_DEBUG_VM")))
                    {
                        var hist = program.Insns.GroupBy(x => roles[x.Handler]).OrderBy(g => g.Key)
                            .Select(g => $"{g.Key}x{g.Count()}");
                        Console.WriteLine($"vm#{id} insns={program.Insns.Length} regs={program.RegCount} longArgs={program.LongArgCount} obj={program.ObjCount} key0={program.Key0:x} key64={program.Key64:x} mask8={program.Mask8} kinds=[{string.Join(",", program.ArgKinds ?? new int[0])}] roles: {string.Join(" ", hist)}");
                        if (Environment.GetEnvironmentVariable("NE_DEBUG_VM") == "2")
                        {
                            if (program.ExceptionRegions != null)
                                for (var ri = 0; ri < program.ExceptionRegions.Length; ri++)
                                {
                                    var rs = program.ExceptionRegions[ri];
                                    if (rs == null || rs.Length == 0) continue;
                                    Console.WriteLine($"  exregion[{ri}] -> " + string.Join("; ", rs.Select(x => $"hk={x.HandlerKind} ck={x.CatchKind} slot={x.Slot} tslot={x.TypeSlot} enc={x.EncPc}")));
                                }
                            if (program.ExceptionRegionMap != null)
                                foreach (var rr in program.ExceptionRegionMap)
                                    Console.WriteLine($"  exmap [{rr.Start},{rr.End}) -> region {rr.RegionIndex}");
                            if (program.ExceptionFrames != null)
                                for (var fi2 = 0; fi2 < program.ExceptionFrames.Length; fi2++)
                                {
                                    var ef2 = program.ExceptionFrames[fi2];
                                    Console.WriteLine($"  exflat[{fi2}] hk={ef2.HandlerKind} ck={ef2.CatchKind} slot={ef2.Slot} tslot={ef2.TypeSlot} enc={ef2.EncPc}");
                                }
                            Console.WriteLine($"  exkind={program.ExceptionKind}");
                            for (var k = 0; k < program.Insns.Length; k++)
                            {
                                var ins = program.Insns[k];
                                var extra = "";
                                if (roles[ins.Handler] == RegVmRole.Branch)
                                    extra = $" kind={decoded.BranchKind[k]} target={decoded.BranchTarget[k]} table={decoded.BranchTable[k]}";
                                if (roles[ins.Handler] == RegVmRole.Alu)
                                    extra = decoded.AluImmForm[k]
                                        ? $" alu=imm idx={decoded.AluImmIndex[k]} word={decoded.AluWord[k]:x}"
                                        : $" alu=reg word={decoded.AluWord[k]:x}";
                                Console.WriteLine($"  [{k}] {roles[ins.Handler]} A={ins.A} B={ins.B} C={ins.C} D={ins.D} imm={ins.Imm}{extra}");
                            }
                        }
                    }
                    if (program.CallSites != null && program.CallSites.Any(x => x.TargetSlot >= 0) &&
                        method.Body != null && method.MethodSig != null &&
                        program.ArgKinds != null && program.ArgKinds.Length > method.Parameters.Count)
                        AttachGenericTargets(method, program);
                    var body = RegVmTranslator.Translate(method, program, decoded, roles, module);
                    method.FreeMethodBody();
                    method.Body = body;
                    restored++;
                }
                catch (Exception ex)
                {
                    if (Environment.GetEnvironmentVariable("NE_DEBUG_VM") == "1")
                        Console.WriteLine(ex);
                    failed.Add($"{method.FullName} vm#{id}: {ex.Message}");
                }
            }

            RestoredMethods = restored;
            FailedMethods = failed.Count;
            profile.RegisterVmMethodsRestored = restored;
            profile.RegisterVmMethodsFailed = failed.Count;
            if (profile.RegisterVmKind == null && profile.RegisterVmDetected)
                profile.RegisterVmKind = "unknown";
            if (restored > 0)
                context.Logger.Info($"{restored} virtualized method(s) devirtualized (7.7.2 register VM).");
            if (failed.Count > 0)
            {
                context.Logger.Warn($"{failed.Count} register-VM method(s) could not be devirtualized:");
                foreach (var line in failed.Take(5))
                    context.Logger.Warn("  " + line);
            }
        }


        private static void AttachGenericTargets(MethodDef method, RegVmProgram program)
        {
            var wrappers = method.Body.Instructions
                .Where(i => i.OpCode.Code == Code.Ldftn &&
                            (i.Operand is MethodDef || (i.Operand is MethodSpec ms && ms.Method is MethodDef)))
                .Select(i => i.Operand is MethodSpec ms2 ? (MethodDef)ms2.Method : (MethodDef)i.Operand)
                .ToList();
            if (wrappers.Count == 0)
                return;
            var hiddenSlots = new List<int>();
            var objIdx = 0;
            for (var i = 0; i < program.ArgKinds.Length; i++)
            {
                if (program.ArgKinds[i] != 2)
                    continue;
                var slot = objIdx < program.ObjArgSlots.Length ? program.ObjArgSlots[objIdx] : -1;
                objIdx++;
                if (i >= method.Parameters.Count)
                    hiddenSlots.Add(slot);
            }

            // hidden arg 0 is default(T); the following hidden args are the delegate wrappers
            var targets = new Dictionary<int, RegVmGenericTarget>();
            for (var i = 0; i < wrappers.Count && i + 1 < hiddenSlots.Count; i++)
            {
                var w = wrappers[i];
                var ps = w.MethodSig.Params;
                var mask = 0;
                for (var j = 1; j < ps.Count; j++)
                    if (ps[j].ElementType == ElementType.ValueType)
                        mask |= 1 << (j - 1);
                var ret = w.MethodSig.RetType.ElementType;
                targets[hiddenSlots[i + 1]] = new RegVmGenericTarget
                {
                    Wrapper = w,
                    ArgCount = ps.Count - 1,
                    ObjArgMask = mask,
                    ReturnKind = ret == ElementType.Void ? 0 :
                        ret == ElementType.Object || ret == ElementType.String || ret == ElementType.Class ? 1 : 2
                };
            }

            program.GenericTargets = targets;
        }

        private static int FindVmId(MethodDef method, HashSet<TypeDef> dispatchers,
            Dictionary<int, RegVmProgram> programs)
        {
            var insns = method.Body.Instructions;
            for (var i = 0; i < insns.Count; i++)
            {
                if (insns[i].OpCode.Code != Code.Call)
                    continue;
                if (!(insns[i].Operand is MethodDef callee))
                    continue;
                if (!dispatchers.Contains(callee.DeclaringType))
                    continue;
                if (callee.MethodSig == null || callee.MethodSig.Params.Count == 0 ||
                    callee.MethodSig.Params[0].ElementType != ElementType.I4)
                    continue;

                for (var j = i - 1; j >= 0 && j >= i - 16; j--)
                {
                    var insn = insns[j];
                    if (!TryGetInt32(insn, out var value))
                        continue;
                    if (programs.ContainsKey(value))
                        return value;
                }
            }

            return -1;
        }

        private static bool TryGetInt32(Instruction insn, out int value)
        {
            switch (insn.OpCode.Code)
            {
                case Code.Ldc_I4: value = (int)insn.Operand; return true;
                case Code.Ldc_I4_S: value = (sbyte)insn.Operand; return true;
                case Code.Ldc_I4_0: value = 0; return true;
                case Code.Ldc_I4_1: value = 1; return true;
                case Code.Ldc_I4_2: value = 2; return true;
                case Code.Ldc_I4_3: value = 3; return true;
                case Code.Ldc_I4_4: value = 4; return true;
                case Code.Ldc_I4_5: value = 5; return true;
                case Code.Ldc_I4_6: value = 6; return true;
                case Code.Ldc_I4_7: value = 7; return true;
                case Code.Ldc_I4_8: value = 8; return true;
                case Code.Ldc_I4_M1: value = -1; return true;
                default: value = 0; return false;
            }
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
    }
}
