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
using dnlib.DotNet.Emit;

namespace NETReactorSlayer.Core.Virtualization
{
    /// <summary>
    ///     Meaning of NET Reactor's VM opcodes. The semantics of each opcode were recovered from the
    ///     interpreter switch inside the obfuscator's dispatcher ("CombineTransaction" / the
    ///     <c>case (NotificationCall)N:</c> block). Opcodes that only ever appear as aliases of another
    ///     opcode are noted in the comment.
    ///     Operand kinds (none/int32/int64/float/double/switch) are NOT listed here on purpose: the
    ///     authoritative table ships inside the VM module, so a build that renumbers its opcodes still parses.
    /// </summary>
    internal static class VmOps
    {
        /// <summary>
        ///     Opcodes that are exactly one CIL instruction. Recovered from the operator each handler calls on
        ///     the VM's Int32 value class ("checked((ushort)m_uint)" is conv.ovf.u2.un, and so on) and confirmed
        ///     by <see cref="VmOpcodeMapper" /> for the handlers it recognises. The table
        ///     covers all 33 conv.*, 11 ldind.*, 10 compare-and-branch and 5 compare instructions once each.
        /// </summary>
        private static readonly Dictionary<byte, OpCode> Cil = new()
        {
            { 0, OpCodes.Conv_R_Un }, { 1, OpCodes.Blt }, { 2, OpCodes.Conv_Ovf_U1 },
            { 4, OpCodes.Conv_Ovf_I4 }, { 6, OpCodes.Conv_Ovf_I1 }, { 8, OpCodes.Ldind_I },
            { 9, OpCodes.Conv_U }, { 12, OpCodes.Conv_I8 }, { 15, OpCodes.Bne_Un }, { 17, OpCodes.Shl },
            { 18, OpCodes.Conv_Ovf_U_Un }, { 19, OpCodes.Conv_Ovf_U8 }, { 20, OpCodes.Div },
            { 21, OpCodes.Sub_Ovf }, { 23, OpCodes.Ble_Un }, { 24, OpCodes.Conv_Ovf_U4_Un },
            { 27, OpCodes.Conv_R8 }, { 28, OpCodes.Conv_I4 }, { 31, OpCodes.Conv_Ovf_U2_Un },
            { 32, OpCodes.Clt_Un }, { 33, OpCodes.Shr }, { 34, OpCodes.Conv_Ovf_I4_Un },
            { 36, OpCodes.Mul_Ovf }, { 39, OpCodes.Conv_Ovf_U2 }, { 44, OpCodes.Conv_Ovf_U },
            { 45, OpCodes.Bge_Un }, { 50, OpCodes.Cgt_Un }, { 51, OpCodes.Conv_Ovf_I }, { 52, OpCodes.Conv_U8 },
            { 53, OpCodes.Ldind_I8 }, { 56, OpCodes.Conv_U2 }, { 64, OpCodes.Neg },
            { 67, OpCodes.Conv_Ovf_I_Un }, { 69, OpCodes.Ldind_U2 }, { 70, OpCodes.Sub_Ovf_Un },
            { 74, OpCodes.Conv_Ovf_I8_Un }, { 75, OpCodes.Conv_Ovf_I2 }, { 76, OpCodes.Beq },
            { 79, OpCodes.Conv_Ovf_U4 }, { 81, OpCodes.Ldind_R8 }, { 84, OpCodes.Xor },
            { 86, OpCodes.Ldind_I2 }, { 93, OpCodes.Ceq }, { 96, OpCodes.Ldind_I1 }, { 97, OpCodes.Ldind_Ref },
            { 99, OpCodes.Div_Un }, { 101, OpCodes.Not }, { 104, OpCodes.Ble }, { 105, OpCodes.Conv_Ovf_I2_Un },
            { 106, OpCodes.Conv_Ovf_I1_Un }, { 108, OpCodes.Box }, { 110, OpCodes.Bgt }, { 111, OpCodes.Rem },
            { 112, OpCodes.Ldind_U1 }, { 113, OpCodes.Stind_R4 }, { 115, OpCodes.Mul_Ovf_Un },
            { 118, OpCodes.Clt }, { 119, OpCodes.Add }, { 121, OpCodes.Conv_R4 }, { 122, OpCodes.Add_Ovf_Un },
            { 125, OpCodes.Shr_Un }, { 127, OpCodes.Conv_I2 }, { 131, OpCodes.Conv_Ovf_U8_Un },
            { 135, OpCodes.Blt_Un }, { 138, OpCodes.Conv_I1 }, { 140, OpCodes.Conv_U1 },
            { 141, OpCodes.Conv_U4 }, { 144, OpCodes.Bgt_Un }, { 147, OpCodes.Ldind_I4 },
            { 148, OpCodes.Conv_Ovf_U1_Un }, { 150, OpCodes.Conv_Ovf_I8 }, { 151, OpCodes.Sub },
            { 154, OpCodes.Mul }, { 156, OpCodes.Cgt }, { 159, OpCodes.Stind_I }, { 163, OpCodes.Stind_R8 },
            { 167, OpCodes.Or }, { 168, OpCodes.Rem_Un }, { 169, OpCodes.Add_Ovf }, { 170, OpCodes.Bge },
            { 172, OpCodes.Conv_I }, { 173, OpCodes.Ldind_U4 }, { 174, OpCodes.And }, { 175, OpCodes.Ldind_R4 },
        };

        /// <summary>The CIL instruction a canonical opcode stands for, or null when it needs its own translation.</summary>
        public static OpCode Direct(byte op) => Cil.TryGetValue(op, out var opCode) ? opCode : null;

        /// <summary>The operand a canonical opcode carries, or null when the opcode does not settle it.</summary>
        public static VmOperandKind? OperandKind(byte op)
        {
            if (Direct(op) is { } direct)
                return direct.OperandType == OperandType.InlineNone ? VmOperandKind.None : VmOperandKind.Int32;
            return op switch
            {
                13 => VmOperandKind.Switch,
                63 => VmOperandKind.Int64,
                71 => VmOperandKind.Double,
                78 => VmOperandKind.Single,
                // ldarg, starg, ldarga, ldloc, stloc, ldloca, ldc.i4, ldstr, br, brtrue, brfalse, leave
                11 or 132 or 123 or 37 or 10 or 152 or 166 or 128 or 100 or 142 or 40 or 158 => VmOperandKind.Int32,
                // call, callvirt, newobj, ld/st(s)fld(a), ldftn, ldvirtftn, newarr, isinst, unbox.any
                117 or 90 or 88 or 42 or 26 or 129 or 126 or 80 or 153 or 164 or 145 or 98 or 57 or 109 =>
                    VmOperandKind.Int32,
                // dup, pop, ldnull, ret, throw, ldlen, stelem
                7 or 89 or 62 or 41 or 165 or 46 or 3 or 29 or 43 or 47 or 48 or 103 or 136 or 146 =>
                    VmOperandKind.None,
                _ => null
            };
        }

        private static readonly Dictionary<byte, string> Names = new()
        {
            { 3, "stelem" }, // alias of 146
            { 5, "unbox" }, // unwraps the boxed value; the type token operand is ignored by the VM
            { 7, "dup" }, // ReplaceTag
            { 10, "stloc" }, // _TaskPolicyArray[i] = pop
            { 11, "ldarg" }, // push _CollectionEventElements[i]
            { 13, "switch" }, // jump table
            { 14, "ldobj" }, // typed load through a managed pointer
            { 16, "nop" }, // alias of 30/65/91/162/171
            { 22, "dictionary load" }, // reads a VM-global dictionary keyed by the popped object; no CIL equivalent
            { 25, "invalid" }, // shares the "throw" body
            { 26, "ldflda" }, // MapPolicy(field, instance)
            { 29, "stelem" }, // alias of 146
            { 30, "nop" },
            { 35, "dictionary store" }, // counterpart of 22
            { 37, "ldloc" }, // push _TaskPolicyArray[i]
            { 38, "initobj" }, // typed default initialisation
            { 40, "brfalse" }, // DefineEditableSingleton
            { 41, "ret" }, // _RequesterServiceErrorCode = -3
            { 42, "ldfld" }, // ResolveField(token).GetValue(instance)
            { 43, "stelem" }, // alias of 146
            { 46, "ldlen" }, // array.Length
            { 47, "stelem" }, // alias of 146
            { 48, "stelem" }, // SetValue(value, index)
            { 49, "stind" }, // ExecuteListener (store through a pointer)
            { 54, "sizeof" }, // EnforceIntegratedGenerator(ResolveType(token))
            { 55, "endfilter" }, // isPolicyDispatcher = pop
            { 57, "isinst" }, // type check, pushes null on failure
            { 58, "ldelem.i" }, // native int element
            { 59, "ldelem.i8" },
            { 60, "ldtoken" }, // ResolveType/Method/Field/Member
            { 61, "ldelem.u1" },
            { 62, "ldnull" }, // push EvaluatorStruct(null)
            { 63, "ldc.i8" },
            { 65, "nop" },
            { 66, "ldelem.i4" },
            { 68, "initblk" }, // ImplementReadableCompiler(address, value, byteCount)
            { 71, "ldc.r8" },
            { 72, "invalid" }, // alias of 25
            { 73, "stind" }, // alias of 49
            { 77, "rethrow" }, // throw policyToken
            { 78, "ldc.r4" },
            { 80, "ldsflda" }, // MapPolicy(field, null)
            { 82, "invalid" },
            { 83, "stelem" }, // typed SetValue with an explicit type token
            { 85, "invalid" },
            { 87, "invalid" },
            { 88, "newobj" },
            { 89, "pop" },
            { 90, "callvirt" },
            { 91, "nop" },
            { 92, "ldelem.r4" },
            { 94, "stind" }, // alias of 49
            { 95, "ldelem.i2" },
            { 98, "newarr" }, // Array.CreateInstance(elementType, count)
            { 100, "br" },
            { 102, "ckfinite" }, // double.IsNaN / IsInfinity checks
            { 103, "stelem" }, // alias of 146
            { 107, "cpblk" }, // ReflectProject(dest, src, byteCount)
            { 109, "unbox.any" }, // DefineScopeCollector().DefineInterruptibleAuthorizer
            { 114, "ldelem.u4" },
            { 116, "invalid" },
            { 117, "call" },
            { 120, "localloc" }, // Marshal.AllocHGlobal
            { 123, "ldarga" }, // CollectionBuilder(index, interpreter)
            { 124, "nop" },
            { 126, "ldsfld" }, // ResolveField(token).GetValue(null)
            { 128, "ldstr" }, // string pool / #US token
            { 129, "stfld" }, // ResolveField(token).SetValue(instance, value)
            { 130, "invalid" },
            { 132, "starg" }, // _CollectionEventElements[i] = pop
            { 133, "ldelem.r8" },
            { 134, "ldelem.any" }, // element type taken from the array
            { 136, "stelem" }, // alias of 146
            { 137, "ldelem.i1" },
            { 139, "stind" }, // alias of 49
            { 142, "brtrue" }, // DefineEditableSingleton
            { 143, "ldelem.u2" },
            { 145, "ldvirtftn" }, // method handle of the most derived override
            { 146, "stelem" }, // SetValue with the array's element type
            { 149, "stind" }, // alias of 49
            { 152, "ldloca" }, // new PolicyEncryptor(index, interpreter)
            { 153, "stsfld" }, // ResolveField(token).SetValue(null, value)
            { 155, "stobj" }, // typed store through a managed pointer
            { 157, "ldelema" }, // IterableInspectorPolicy(index, array)
            { 158, "leave" }, // _RequesterServiceErrorCode = target, unwind
            { 160, "endfinally" }, // isAdjustableAggregator = true
            { 161, "ldelem.any" }, // typed element load with a type token
            { 162, "nop" },
            { 164, "ldftn" }, // ResolveMethod(token).MethodHandle
            { 165, "throw" }, // throw (Exception)pop
            { 166, "ldc.i4" },
            { 171, "nop" },
        };

        public static string Name(byte op) =>
            Direct(op)?.Name ?? (Names.TryGetValue(op, out var name) ? name : $"op{op}");
    }
}
