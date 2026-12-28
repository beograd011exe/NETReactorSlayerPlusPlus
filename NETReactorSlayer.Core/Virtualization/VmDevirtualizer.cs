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
using dnlib.DotNet.Writer;

namespace NETReactorSlayer.Core.Virtualization
{
    /// <summary>
    ///     Turns NET Reactor VM bytecode back into a <see cref="CilBody" />.
    ///     The translation is a straight line-per-opcode mapping: every VM instruction produces at least one
    ///     CIL instruction, so VM instruction indices can be resolved to CIL branch targets afterwards.
    /// </summary>
    internal sealed class VmDevirtualizer
    {
        private readonly ModuleDefMD _module;
        private readonly VmModule _vm;

        public VmDevirtualizer(ModuleDefMD module, VmModule vm)
        {
            _module = module;
            _vm = vm;
        }

        /// <summary>
        ///     Translates VM method <paramref name="vmIndex" /> into the body of <paramref name="target" />.
        /// </summary>
        public CilBody Translate(int vmIndex, MethodDef target)
        {
            if (vmIndex < 0 || vmIndex >= _vm.Methods.Count)
                throw new VirtualizationException($"VM method index {vmIndex} is out of range (0..{_vm.Methods.Count - 1})");

            var vmMethod = _vm.Methods[vmIndex];
            var body = new CilBody { InitLocals = true };

            foreach (var encoded in vmMethod.Locals)
                body.Variables.Add(new Local(DecodeLocalType(encoded)));

            InferLocalTypes(vmMethod, body);

            var code = new List<Instruction>();
            var labels = new Dictionary<int, Instruction>();
            var stack = new Stack<TypeSig>();
            var pendingBranches = new List<(Instruction Instruction, int Target)>();
            var pendingSwitches = new List<(Instruction Instruction, int[] Targets)>();

            // The VM is type erased: locals are declared as object even when they really hold a byte[],
            // and constants are pushed as ints even when they end up in an object slot. Track the last
            // value stored into each local so element types and boxing can be recovered, and box where
            // a value type is written into a reference typed location (the VM boxes implicitly).
            var concrete = new TypeSig[body.Variables.Count];

            void Push(TypeSig type) => stack.Push(type);

            TypeSig Pop()
            {
                if (stack.Count == 0)
                    return null;
                return stack.Pop();
            }

            Instruction Emit(OpCode opCode, object operand = null)
            {
                var instruction = new Instruction(opCode, operand);
                code.Add(instruction);
                return instruction;
            }

            /// <summary>Emits a box when a value type is stored into a reference typed location.</summary>
            void Coerce(TypeSig value, TypeSig target)
            {
                if (value == null || target == null)
                    return;
                if (!value.IsValueType || target.IsValueType)
                    return;

                var typeDefOrRef = value.ToTypeDefOrRef();
                if (typeDefOrRef != null)
                    Emit(OpCodes.Box, typeDefOrRef);
            }

            void Binary(OpCode opCode)
            {
                Pop();
                Pop();
                Emit(opCode);
                Push(null);
            }

            void ComparePush(OpCode opCode)
            {
                Pop();
                Pop();
                Emit(opCode);
                Push(_module.CorLibTypes.Boolean);
            }

            void Branch(OpCode opCode, int target)
            {
                if (opCode.Code is Code.Blt or Code.Ble or Code.Bgt or Code.Bge or Code.Beq or Code.Bne_Un)
                {
                    Pop();
                    Pop();
                }
                else if (opCode.Code is Code.Brtrue or Code.Brfalse)
                {
                    Pop();
                }

                pendingBranches.Add((Emit(opCode), target));
            }

            foreach (var instruction in vmMethod.Instructions)
            {
                var startIndex = code.Count;
                if (instruction.Direct != null)
                {
                    TranslateDirect(instruction);
                    labels[instruction.Index] = code[startIndex];
                    continue;
                }

                switch (instruction.Op)
                {
                    case 166: // ldc.i4
                        Emit(OpCodes.Ldc_I4, instruction.Operand is int i4 ? i4 : 0);
                        Push(_module.CorLibTypes.Int32);
                        break;
                    case 63: // ldc.i8
                        Emit(OpCodes.Ldc_I8, instruction.Operand is long i8 ? i8 : 0L);
                        Push(_module.CorLibTypes.Int64);
                        break;
                    case 78: // ldc.r4
                        Emit(OpCodes.Ldc_R4, instruction.Operand is float r4 ? r4 : 0f);
                        Push(_module.CorLibTypes.Single);
                        break;
                    case 71: // ldc.r8
                        Emit(OpCodes.Ldc_R8, instruction.Operand is double r8 ? r8 : 0d);
                        Push(_module.CorLibTypes.Double);
                        break;
                    case 128: // ldstr
                        Emit(OpCodes.Ldstr, ResolveString(AsInt(instruction.Operand)));
                        Push(_module.CorLibTypes.String);
                        break;

                    // dnlib requires the actual Parameter/Local object as the operand for the short
                    // variable opcodes; an int operand is rejected by the writer.
                    case 11: // ldarg
                    {
                        var parameter = GetParameter(target, AsInt(instruction.Operand));
                        Emit(OpCodes.Ldarg, parameter);
                        Push(parameter?.Type);
                        break;
                    }
                    case 132: // starg
                    {
                        var parameter = GetParameter(target, AsInt(instruction.Operand));
                        Coerce(Pop(), parameter.Type);
                        Emit(OpCodes.Starg, parameter);
                        break;
                    }
                    case 123: // ldarga
                    {
                        var parameter = GetParameter(target, AsInt(instruction.Operand));
                        Emit(OpCodes.Ldarga, parameter);
                        Push(ByRef(parameter?.Type));
                        break;
                    }
                    case 37: // ldloc
                    {
                        var local = GetLocal(body, AsInt(instruction.Operand));
                        Emit(OpCodes.Ldloc, local);
                        Push(concrete[local.Index] ?? local.Type);
                        break;
                    }
                    case 10: // stloc
                    {
                        var local = GetLocal(body, AsInt(instruction.Operand));
                        var valueType = Pop();
                        Coerce(valueType, local.Type);
                        Emit(OpCodes.Stloc, local);
                        concrete[local.Index] = valueType ?? local.Type;
                        break;
                    }
                    case 152: // ldloca
                    {
                        var local = GetLocal(body, AsInt(instruction.Operand));
                        Emit(OpCodes.Ldloca, local);
                        Push(ByRef(local?.Type));
                        break;
                    }

                    case 117: // call
                    case 90: // callvirt
                    {
                        var callee = ResolveMethod(instruction.Operand);
                        if (callee == null)
                            throw new VirtualizationException($"cannot resolve call token 0x{AsInt(instruction.Operand):X8}");

                        for (var i = 0; i < callee.MethodSig.Params.Count; i++)
                            Pop();
                        // A non-virtual call to an instance method (base calls, struct methods) also takes 'this'.
                        if (callee.MethodSig.HasThis)
                            Pop(); // this

                        Emit(instruction.Op == 90 ? OpCodes.Callvirt : OpCodes.Call, callee);
                        if (callee.MethodSig.RetType.ElementType != ElementType.Void)
                            Push(callee.MethodSig.RetType);
                        break;
                    }
                    case 88: // newobj
                    {
                        var ctor = ResolveMethod(instruction.Operand);
                        if (ctor == null)
                            throw new VirtualizationException($"cannot resolve constructor token 0x{AsInt(instruction.Operand):X8}");

                        for (var i = 0; i < ctor.MethodSig.Params.Count; i++)
                            Pop();

                        Emit(OpCodes.Newobj, ctor);
                        Push(ctor.DeclaringType?.ToTypeSig());
                        break;
                    }
                    case 42: // ldfld
                    {
                        var field = ResolveField(instruction.Operand);
                        Pop();
                        Emit(OpCodes.Ldfld, field);
                        Push(field?.FieldSig?.Type);
                        break;
                    }
                    case 26: // ldflda
                    {
                        var field = ResolveField(instruction.Operand);
                        Pop();
                        Emit(OpCodes.Ldflda, field);
                        Push(ByRef(field?.FieldSig?.Type));
                        break;
                    }
                    case 129: // stfld
                    {
                        var field = ResolveField(instruction.Operand);
                        var valueType = Pop();
                        Pop();
                        Coerce(valueType, field?.FieldSig?.Type);
                        Emit(OpCodes.Stfld, field);
                        break;
                    }
                    case 126: // ldsfld
                    {
                        var field = ResolveField(instruction.Operand);
                        Emit(OpCodes.Ldsfld, field);
                        Push(field?.FieldSig?.Type);
                        break;
                    }
                    case 80: // ldsflda
                    {
                        var field = ResolveField(instruction.Operand);
                        Emit(OpCodes.Ldsflda, field);
                        Push(ByRef(field?.FieldSig?.Type));
                        break;
                    }
                    case 153: // stsfld
                    {
                        var field = ResolveField(instruction.Operand);
                        Coerce(Pop(), field?.FieldSig?.Type);
                        Emit(OpCodes.Stsfld, field);
                        break;
                    }

                    case 60: // ldtoken
                        Emit(OpCodes.Ldtoken, _module.ResolveToken((uint)AsInt(instruction.Operand)) as object);
                        Push(_module.CorLibTypes.Object);
                        break;
                    case 164: // ldftn
                        Emit(OpCodes.Ldftn, ResolveMethod(instruction.Operand));
                        Push(_module.CorLibTypes.IntPtr);
                        break;
                    case 145: // ldvirtftn: the VM pops the object and resolves its most derived override
                        Pop();
                        Emit(OpCodes.Ldvirtftn, ResolveMethod(instruction.Operand));
                        Push(_module.CorLibTypes.IntPtr);
                        break;

                    case 54: // sizeof
                        Emit(OpCodes.Sizeof, ResolveType(instruction.Operand));
                        Push(_module.CorLibTypes.UInt32);
                        break;
                    case 98: // newarr
                    {
                        var elementType = TypeSigOf(ResolveType(instruction.Operand)) ?? _module.CorLibTypes.Object;
                        Pop();
                        Emit(OpCodes.Newarr, elementType.ToTypeDefOrRef());
                        Push(new SZArraySig(elementType));
                        break;
                    }
                    case 157: // ldelema
                    {
                        var elementType = TypeSigOf(ResolveType(instruction.Operand));
                        Pop();
                        Pop();
                        Emit(OpCodes.Ldelema, elementType?.ToTypeDefOrRef());
                        Push(ByRef(elementType));
                        break;
                    }
                    case 46: // ldlen
                        Pop();
                        Emit(OpCodes.Ldlen);
                        Push(_module.CorLibTypes.UIntPtr);
                        break;
                    case 61: Ldelem(OpCodes.Ldelem_U1, _module.CorLibTypes.Byte); break;
                    case 66: Ldelem(OpCodes.Ldelem_I4, _module.CorLibTypes.Int32); break;
                    case 58: Ldelem(OpCodes.Ldelem_I, _module.CorLibTypes.IntPtr); break;
                    case 59: Ldelem(OpCodes.Ldelem_I8, _module.CorLibTypes.Int64); break;
                    case 92: Ldelem(OpCodes.Ldelem_R4, _module.CorLibTypes.Single); break;
                    case 95: Ldelem(OpCodes.Ldelem_I2, _module.CorLibTypes.Int16); break;
                    case 114: Ldelem(OpCodes.Ldelem_U4, _module.CorLibTypes.UInt32); break;
                    case 133: Ldelem(OpCodes.Ldelem_R8, _module.CorLibTypes.Double); break;
                    case 137: Ldelem(OpCodes.Ldelem_I1, _module.CorLibTypes.SByte); break;
                    case 143: Ldelem(OpCodes.Ldelem_U2, _module.CorLibTypes.UInt16); break;
                    case 161: // ldelem.any with an explicit type token
                    {
                        var elementType = TypeSigOf(ResolveType(instruction.Operand));
                        Pop();
                        Pop();
                        Emit(OpCodes.Ldelem, elementType?.ToTypeDefOrRef());
                        Push(elementType);
                        break;
                    }
                    case 134: // ldelem.any with the array's element type
                    {
                        Pop();
                        var arrayType = Pop();
                        var elementType = ElementTypeOf(arrayType) ?? _module.CorLibTypes.Object;
                        Emit(OpCodes.Ldelem, elementType.ToTypeDefOrRef());
                        Push(elementType);
                        break;
                    }

                    case 48: // stelem
                    case 146: // stelem
                    case 3:
                    case 29:
                    case 43:
                    case 47:
                    case 103:
                    case 136:
                    {
                        var valueType = Pop();
                        Pop(); // index
                        var arrayType = Pop();
                        var elementType = ElementTypeOf(arrayType) ?? valueType ?? _module.CorLibTypes.Object;
                        Coerce(valueType, elementType);
                        Emit(OpCodes.Stelem, elementType.ToTypeDefOrRef());
                        break;
                    }
                    case 83: // stelem with an explicit type token
                    {
                        var elementType = TypeSigOf(ResolveType(instruction.Operand));
                        var valueType = Pop();
                        Pop();
                        Pop();
                        Coerce(valueType, elementType);
                        Emit(OpCodes.Stelem, elementType?.ToTypeDefOrRef());
                        break;
                    }

                    case 14: // ldobj
                    {
                        var type = TypeSigOf(ResolveType(instruction.Operand));
                        Pop();
                        Emit(OpCodes.Ldobj, type?.ToTypeDefOrRef());
                        Push(type);
                        break;
                    }
                    case 155: // stobj
                    case 35:
                    {
                        var type = instruction.Op == 155
                            ? TypeSigOf(ResolveType(instruction.Operand))
                            : _module.CorLibTypes.Object;
                        var valueType = Pop();
                        Pop();
                        Coerce(valueType, type);
                        Emit(OpCodes.Stobj, type.ToTypeDefOrRef());
                        break;
                    }
                    case 38: // initobj
                        Pop();
                        Emit(OpCodes.Initobj, ResolveType(instruction.Operand));
                        break;
                    case 22: // untyped ldobj
                        Pop();
                        Emit(OpCodes.Ldobj, _module.CorLibTypes.Object.ToTypeDefOrRef());
                        Push(_module.CorLibTypes.Object);
                        break;

                    case 49: // stind
                    case 73:
                    case 94:
                    case 113:
                    case 139:
                    case 149:
                    case 159:
                    case 163:
                    {
                        var valueType = Pop();
                        var addressType = Pop();
                        Emit(StindFor(ElementTypeOf(addressType) ?? valueType));
                        break;
                    }

                    case 7: // dup
                    {
                        var top = stack.Count > 0 ? stack.Peek() : null;
                        Emit(OpCodes.Dup);
                        Push(top);
                        break;
                    }
                    case 89: // pop
                        Pop();
                        Emit(OpCodes.Pop);
                        break;
                    case 62: // ldnull
                        Emit(OpCodes.Ldnull);
                        Push(_module.CorLibTypes.Object);
                        break;

                    case 119: Binary(OpCodes.Add); break;
                    case 151: Binary(OpCodes.Sub); break;
                    case 154: Binary(OpCodes.Mul); break;
                    case 20: case 99: Binary(OpCodes.Div); break;
                    case 111: case 168: Binary(OpCodes.Rem); break;
                    case 84: Binary(OpCodes.Xor); break;
                    case 174: Binary(OpCodes.And); break;
                    case 167: Binary(OpCodes.Or); break;
                    case 17: Binary(OpCodes.Shl); break;
                    case 33: case 125: Binary(OpCodes.Shr); break;
                    case 21: case 70: Binary(OpCodes.Sub_Ovf); break;
                    case 36: case 115: Binary(OpCodes.Mul_Ovf); break;
                    case 122: case 169: Binary(OpCodes.Add_Ovf); break;

                    case 64: // neg
                        Pop();
                        Emit(OpCodes.Neg);
                        Push(null);
                        break;
                    case 101: // not
                        Pop();
                        Emit(OpCodes.Not);
                        Push(null);
                        break;
                    case 102: // ckfinite
                        Pop();
                        Emit(OpCodes.Ckfinite);
                        Push(_module.CorLibTypes.Double);
                        break;

                    case 2: Convert(OpCodes.Conv_Ovf_U1, _module.CorLibTypes.Byte); break;
                    case 6: case 96: Convert(OpCodes.Conv_Ovf_I1, _module.CorLibTypes.SByte); break;
                    case 31: case 39: Convert(OpCodes.Conv_Ovf_U2, _module.CorLibTypes.UInt16); break;
                    case 75: case 86: case 105: case 106: case 131: Convert(OpCodes.Conv_Ovf_I2, _module.CorLibTypes.Int16); break;
                    case 4: case 5: case 28: case 34: case 147: Convert(OpCodes.Conv_I4, _module.CorLibTypes.Int32); break;
                    case 24: case 56: case 141: case 173: Convert(OpCodes.Conv_U4, _module.CorLibTypes.UInt32); break;
                    case 12: case 53: case 74: case 150: Convert(OpCodes.Conv_I8, _module.CorLibTypes.Int64); break;
                    case 19: case 52: Convert(OpCodes.Conv_Ovf_U8, _module.CorLibTypes.UInt64); break;
                    case 79: Convert(OpCodes.Conv_Ovf_U4, _module.CorLibTypes.UInt32); break;
                    case 140: case 148: case 112: case 138: case 127: Convert(OpCodes.Conv_Ovf_U1, _module.CorLibTypes.Byte); break;
                    case 69: Convert(OpCodes.Conv_Ovf_U2, _module.CorLibTypes.UInt16); break;
                    case 27: case 0: case 81: Convert(OpCodes.Conv_R8, _module.CorLibTypes.Double); break;
                    case 121: case 175: Convert(OpCodes.Conv_R4, _module.CorLibTypes.Single); break;
                    case 8: case 9: case 18: case 44: case 51: case 67: case 172:
                        Convert(OpCodes.Conv_I, _module.CorLibTypes.IntPtr); break;

                    case 1: Branch(OpCodes.Blt, AsInt(instruction.Operand)); break;
                    case 23: Branch(OpCodes.Ble, AsInt(instruction.Operand)); break;
                    case 104: case 110: case 156: Branch(OpCodes.Bgt, AsInt(instruction.Operand)); break;
                    case 45: case 170: Branch(OpCodes.Bge, AsInt(instruction.Operand)); break;
                    case 76: Branch(OpCodes.Beq, AsInt(instruction.Operand)); break;
                    case 15: case 144: Branch(OpCodes.Bne_Un, AsInt(instruction.Operand)); break;
                    case 40: Branch(OpCodes.Brfalse, AsInt(instruction.Operand)); break;
                    case 142: Branch(OpCodes.Brtrue, AsInt(instruction.Operand)); break;
                    case 100: Branch(OpCodes.Br, AsInt(instruction.Operand)); break;
                    case 158: Branch(OpCodes.Leave, AsInt(instruction.Operand)); break;

                    case 32: ComparePush(OpCodes.Clt); break;
                    case 118: ComparePush(OpCodes.Clt); break;
                    case 50: ComparePush(OpCodes.Cgt); break;
                    case 93: ComparePush(OpCodes.Ceq); break;
                    case 135: // clt + brtrue
                        Pop();
                        Pop();
                        Emit(OpCodes.Clt);
                        Emit(OpCodes.Dup);
                        Push(_module.CorLibTypes.Boolean);
                        pendingBranches.Add((Emit(OpCodes.Brtrue), AsInt(instruction.Operand)));
                        break;

                    case 13: // switch
                        Pop();
                        pendingSwitches.Add((Emit(OpCodes.Switch), instruction.Operand as int[] ?? Array.Empty<int>()));
                        break;

                    case 41: // ret
                        if (target.MethodSig.RetType.ElementType != ElementType.Void)
                            Pop();
                        Emit(OpCodes.Ret);
                        break;
                    case 77: // rethrow
                        Emit(OpCodes.Rethrow);
                        break;
                    case 165: // throw
                        Pop();
                        Emit(OpCodes.Throw);
                        break;
                    case 160: // endfinally
                        Emit(OpCodes.Endfinally);
                        break;
                    case 55: // endfilter
                        Pop();
                        Emit(OpCodes.Endfilter);
                        break;

                    case 68: case 107: // cpblk
                        Pop();
                        Pop();
                        Pop();
                        Emit(OpCodes.Cpblk);
                        break;
                    case 120: // localloc
                        Pop();
                        Emit(OpCodes.Localloc);
                        Push(_module.CorLibTypes.IntPtr);
                        break;
                    case 57: // isinst
                    {
                        var type = TypeSigOf(ResolveType(instruction.Operand));
                        Pop();
                        Emit(OpCodes.Isinst, type?.ToTypeDefOrRef());
                        Push(type);
                        break;
                    }
                    case 108: // unbox.any
                    {
                        var type = TypeSigOf(ResolveType(instruction.Operand));
                        Pop();
                        Emit(OpCodes.Unbox_Any, type?.ToTypeDefOrRef());
                        Push(type);
                        break;
                    }
                    case 109: // castclass
                    {
                        var type = TypeSigOf(ResolveType(instruction.Operand));
                        Pop();
                        Emit(OpCodes.Castclass, type?.ToTypeDefOrRef());
                        Push(type);
                        break;
                    }
                    case 97: // re-box the value with its runtime type: no code needed
                        break;

                    case 16: case 30: case 65: case 91: case 124: case 162: case 171:
                        Emit(OpCodes.Nop);
                        break;

                    default:
                        throw new VirtualizationException(
                            $"unsupported VM opcode {instruction.Op} ({VmOps.Name(instruction.Op)}) at instruction {instruction.Index}");
                }

                // Every VM instruction must own at least one CIL instruction so branch targets stay valid.
                if (code.Count == startIndex)
                    Emit(OpCodes.Nop);
                labels[instruction.Index] = code[startIndex];
            }

            // Sentinal label for branches that point one past the last instruction.
            var end = Emit(OpCodes.Nop);

            foreach (var (branch, targetIndex) in pendingBranches)
                branch.Operand = targetIndex >= 0 && targetIndex < vmMethod.Instructions.Count
                    ? labels[targetIndex]
                    : end;

            foreach (var (switchInstruction, targets) in pendingSwitches)
            {
                var resolved = new Instruction[targets.Length];
                for (var i = 0; i < targets.Length; i++)
                    resolved[i] = targets[i] >= 0 && targets[i] < vmMethod.Instructions.Count ? labels[targets[i]] : end;
                switchInstruction.Operand = resolved;
            }

            foreach (var handler in vmMethod.Handlers)
            {
                var type = handler.Kind switch
                {
                    0 => ExceptionHandlerType.Catch,
                    1 => ExceptionHandlerType.Filter,
                    2 => ExceptionHandlerType.Finally,
                    _ => ExceptionHandlerType.Fault
                };

                var clause = new ExceptionHandler(type)
                {
                    TryStart = Label(labels, handler.TryStart, end),
                    TryEnd = Label(labels, handler.TryEnd + 1, end),
                    HandlerStart = Label(labels, handler.HandlerStart, end),
                    HandlerEnd = Label(labels, handler.HandlerEnd + 1, end)
                };

                if (type == ExceptionHandlerType.Catch)
                    clause.CatchType = ResolveType(handler.Extra);
                else if (type == ExceptionHandlerType.Filter)
                    clause.FilterStart = Label(labels, handler.Extra, end);

                body.ExceptionHandlers.Add(clause);
            }

            foreach (var instruction in code)
                body.Instructions.Add(instruction);

            // Validate the generated body before it reaches the writer: dnlib only reports a bad stack
            // through its logger, and the slayer writes with a non-throwing logger, so a silent
            // corruption would otherwise end up in the output file.
            if (!MaxStackCalculator.GetMaxStack(body.Instructions, body.ExceptionHandlers, out var maxStack))
                throw new VirtualizationException(
                    $"generated IL for method 0x{target.MDToken.Raw:X8} (vm#{vmIndex}) has an inconsistent evaluation stack");

            body.MaxStack = (ushort)Math.Min(ushort.MaxValue, Math.Max(8u, maxStack));
            return body;

            void TranslateDirect(VmInstruction instruction)
            {
                var opCode = instruction.Direct;
                if (opCode.OperandType == OperandType.InlineBrTarget)
                {
                    Pop();
                    Pop();
                    pendingBranches.Add((Emit(opCode), AsInt(instruction.Operand)));
                }
                else if (opCode.Code is Code.Ceq or Code.Clt or Code.Clt_Un or Code.Cgt or Code.Cgt_Un)
                    ComparePush(opCode);
                else if (opCode.StackBehaviourPop == StackBehaviour.Pop1_pop1)
                    Binary(opCode);
                else if (opCode.Code == Code.Box)
                {
                    var type = TypeSigOf(ResolveType(instruction.Operand));
                    Pop();
                    Emit(OpCodes.Box, type?.ToTypeDefOrRef());
                    Push(_module.CorLibTypes.Object);
                }
                else
                    Convert(opCode, ConversionResult(opCode));
            }

            // Only types that need a box when stored into an object slot matter; null means "unknown".
            TypeSig ConversionResult(OpCode opCode) => opCode.Code switch
            {
                Code.Neg or Code.Not => null,
                _ => opCode.StackBehaviourPush switch
                {
                    StackBehaviour.Pushi8 => _module.CorLibTypes.Int64,
                    StackBehaviour.Pushr4 => _module.CorLibTypes.Single,
                    StackBehaviour.Pushr8 => _module.CorLibTypes.Double,
                    StackBehaviour.Pushi => _module.CorLibTypes.Int32,
                    _ => null
                }
            };

            void Ldelem(OpCode opCode, TypeSig elementType)
            {
                Pop();
                Pop();
                Emit(opCode);
                Push(elementType);
            }

            void Convert(OpCode opCode, TypeSig resultType)
            {
                Pop();
                Emit(opCode);
                Push(resultType);
            }
        }

        /// <summary>
        ///     The VM declares most local slots as <c>object</c>, which loses array element types and forces
        ///     the translator to guess (for example when emitting <c>stelem</c>). Slots that are written
        ///     exactly once are given the type of the value that is stored into them, which is what the
        ///     original, pre-virtualization IL used.
        /// </summary>
        private void InferLocalTypes(VmMethod vmMethod, CilBody body)
        {
            var stores = new int[body.Variables.Count];
            var storedTypes = new TypeSig[body.Variables.Count];

            for (var i = 0; i < vmMethod.Instructions.Count; i++)
            {
                var instruction = vmMethod.Instructions[i];
                if (instruction.Op != 10) // stloc
                    continue;

                var index = AsInt(instruction.Operand);
                if (index < 0 || index >= stores.Length)
                    continue;

                stores[index]++;
                if (i > 0)
                    storedTypes[index] = ProducerType(vmMethod.Instructions[i - 1]);
            }

            for (var i = 0; i < body.Variables.Count; i++)
            {
                if (stores[i] != 1 || storedTypes[i] == null)
                    continue;
                if (body.Variables[i].Type.ElementType != ElementType.Object)
                    continue;
                if (storedTypes[i].ElementType == ElementType.Object || storedTypes[i].IsByRef)
                    continue;

                body.Variables[i].Type = storedTypes[i];
            }
        }

        /// <summary>Best-effort type of the value produced by an instruction, used by the local inference.</summary>
        private TypeSig ProducerType(VmInstruction instruction) => instruction.Op switch
        {
            98 => new SZArraySig(TypeSigOf(ResolveType(instruction.Operand)) ?? _module.CorLibTypes.Object),
            128 => _module.CorLibTypes.String,
            62 => _module.CorLibTypes.Object,
            117 or 90 => ResolveMethod(instruction.Operand) is { } method &&
                         method.MethodSig.RetType.ElementType != ElementType.Void
                ? method.MethodSig.RetType
                : null,
            88 => ResolveMethod(instruction.Operand)?.DeclaringType?.ToTypeSig(),
            126 or 42 => ResolveField(instruction.Operand)?.FieldSig?.Type,
            14 => TypeSigOf(ResolveType(instruction.Operand)),
            166 => _module.CorLibTypes.Int32,
            63 => _module.CorLibTypes.Int64,
            71 => _module.CorLibTypes.Double,
            78 => _module.CorLibTypes.Single,
            _ => null
        };

        private static Instruction Label(IReadOnlyDictionary<int, Instruction> labels, int index, Instruction end) =>
            labels.TryGetValue(index, out var instruction) ? instruction : end;

        private static int AsInt(object operand) => operand switch
        {
            int value => value,
            long value => (int)value,
            _ => 0
        };

        private static TypeSig ElementTypeOf(TypeSig type) => type switch
        {
            SZArraySig array => array.Next,
            ArraySig array => array.Next,
            ByRefSig byRef => byRef.Next,
            _ => null
        };

        private static TypeSig ByRef(TypeSig type) => type == null ? null : new ByRefSig(type);

        private static Local GetLocal(CilBody body, int index)
        {
            if (index < 0 || index >= body.Variables.Count)
                throw new VirtualizationException($"local index {index} is out of range (0..{body.Variables.Count - 1})");
            return body.Variables[index];
        }

        /// <summary>
        ///     Maps an IL argument index (0 = this for instance methods) to the dnlib parameter.
        ///     dnlib's <see cref="ParameterList" /> already includes the hidden this parameter at index 0.
        /// </summary>
        private static Parameter GetParameter(MethodDef method, int index)
        {
            if (index < 0 || index >= method.Parameters.Count)
                throw new VirtualizationException(
                    $"argument index {index} is out of range (0..{method.Parameters.Count - 1})");
            return method.Parameters[index];
        }

        private static OpCode StindFor(TypeSig type) => type?.ElementType switch
        {
            ElementType.Boolean or ElementType.I1 or ElementType.U1 => OpCodes.Stind_I1,
            ElementType.Char or ElementType.I2 or ElementType.U2 => OpCodes.Stind_I2,
            ElementType.I4 or ElementType.U4 => OpCodes.Stind_I4,
            ElementType.I8 or ElementType.U8 => OpCodes.Stind_I8,
            ElementType.R4 => OpCodes.Stind_R4,
            ElementType.R8 => OpCodes.Stind_R8,
            ElementType.I or ElementType.U or ElementType.I or ElementType.U => OpCodes.Stind_I,
            _ => OpCodes.Stind_Ref
        };

        private string ResolveString(int index)
        {
            if (_vm.Strings.Count > 0)
                return index >= 0 && index < _vm.Strings.Count ? _vm.Strings[index] : string.Empty;

            try
            {
                return _module.USStream?.Read((uint)index) ?? string.Empty;
            }
            catch
            {
                return string.Empty;
            }
        }

        private IMethod ResolveMethod(object operand)
        {
            try
            {
                return _module.ResolveToken((uint)AsInt(operand)) as IMethod;
            }
            catch
            {
                return null;
            }
        }

        private IField ResolveField(object operand)
        {
            try
            {
                return _module.ResolveToken((uint)AsInt(operand)) as IField;
            }
            catch
            {
                return null;
            }
        }

        private ITypeDefOrRef ResolveType(object operand)
        {
            try
            {
                return _module.ResolveToken((uint)AsInt(operand)) as ITypeDefOrRef;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>Decodes the local type descriptor used by the VM method header.</summary>
        private TypeSig DecodeLocalType(int encoded)
        {
            var byRef = (encoded & 0x20) != 0;
            var type = (encoded & 0x1F) switch
            {
                1 => _module.CorLibTypes.SByte,
                2 => _module.CorLibTypes.Byte,
                3 => _module.CorLibTypes.Int16,
                4 => _module.CorLibTypes.UInt16,
                5 => _module.CorLibTypes.Int32,
                6 => _module.CorLibTypes.UInt32,
                7 => _module.CorLibTypes.Int64,
                8 => _module.CorLibTypes.UInt64,
                9 => _module.CorLibTypes.Single,
                10 => _module.CorLibTypes.Double,
                11 => _module.CorLibTypes.Boolean,
                12 => _module.CorLibTypes.IntPtr,
                13 => _module.CorLibTypes.UIntPtr,
                14 => _module.CorLibTypes.String,
                15 => _module.CorLibTypes.Char,
                _ => _module.CorLibTypes.Object
            };

            return byRef ? new ByRefSig(type) : type;
        }

        /// <summary>
        ///     Maps a metadata type reference to a <see cref="TypeSig" />, normalising corlib primitives so
        ///     that <c>System.Byte</c> becomes <see cref="ElementType.U1" /> instead of a class type.
        ///     Without this the generated <c>stelem</c>/<c>ldelema</c> operands would not match the arrays.
        /// </summary>
        private TypeSig TypeSigOf(ITypeDefOrRef type)
        {
            if (type == null)
                return null;
            if (type is TypeSpec spec)
                return spec.TypeSig;

            var corlib = _module.CorLibTypes;
            return type.FullName switch
            {
                "System.Void" => corlib.Void,
                "System.Boolean" => corlib.Boolean,
                "System.Char" => corlib.Char,
                "System.SByte" => corlib.SByte,
                "System.Byte" => corlib.Byte,
                "System.Int16" => corlib.Int16,
                "System.UInt16" => corlib.UInt16,
                "System.Int32" => corlib.Int32,
                "System.UInt32" => corlib.UInt32,
                "System.Int64" => corlib.Int64,
                "System.UInt64" => corlib.UInt64,
                "System.Single" => corlib.Single,
                "System.Double" => corlib.Double,
                "System.String" => corlib.String,
                "System.Object" => corlib.Object,
                "System.IntPtr" => corlib.IntPtr,
                "System.UIntPtr" => corlib.UIntPtr,
                "System.TypedReference" => corlib.TypedReference,
                _ => type.ToTypeSig()
            };
        }
    }

    /// <summary>Raised when a VM method cannot be translated; the message names the offending opcode.</summary>
    internal sealed class VirtualizationException : Exception
    {
        public VirtualizationException(string message) : base(message)
        {
        }
    }
}
