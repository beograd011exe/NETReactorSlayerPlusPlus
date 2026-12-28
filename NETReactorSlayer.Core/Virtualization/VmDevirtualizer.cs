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
using de4dot.blocks;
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
        private GenericParamContext _genericContext;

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
            _genericContext = GenericParamContext.Create(target);

            // Slots that are not primitives are declared as object, whatever they hold (a byte[], a DateTime).
            // Each pass reports what the code puts into them; typing one slot can reveal the type of the next.
            var locals = vmMethod.Locals.Select(DecodeLocalType).ToArray();
            while (true)
            {
                var body = TranslateBody(vmIndex, vmMethod, target, locals, out var evidence);
                if (!InferLocalTypes(locals, evidence))
                    return body;
            }
        }

        private CilBody TranslateBody(int vmIndex, VmMethod vmMethod, MethodDef target, TypeSig[] locals,
            out List<TypeSig>[] evidence)
        {
            var body = new CilBody { InitLocals = true };
            foreach (var type in locals)
                body.Variables.Add(new Local(type));

            var code = new List<Instruction>();
            var labels = new Dictionary<int, Instruction>();
            var pendingBranches = new List<(Instruction Instruction, int Target)>();
            var pendingSwitches = new List<(Instruction Instruction, int[] Targets)>();

            // Types on the evaluation stack; null is "unknown". They decide element types, boxing and which
            // stind to use, so they follow the control flow: a block after a br/ret starts with what its
            // predecessors left on the stack, a handler with the exception object.
            var stack = new Stack<TypeSig>();
            var entryStacks = new Dictionary<int, TypeSig[]>();
            var handlerStacks = new Dictionary<int, TypeSig[]>();
            var reachable = true;
            foreach (var handler in vmMethod.Handlers)
            {
                handlerStacks[handler.HandlerStart] = handler.Kind switch
                {
                    0 => new[] { TypeSigOf(ResolveType(handler.Extra)) },
                    1 => new TypeSig[] { _module.CorLibTypes.Object },
                    _ => Array.Empty<TypeSig>()
                };
                if (handler.Kind == 1)
                    handlerStacks[handler.Extra] = new TypeSig[] { _module.CorLibTypes.Object };
            }

            // Last value stored into each local: array element types survive even in a slot that stays object.
            var concrete = new TypeSig[locals.Length];
            var addressOf = new Dictionary<TypeSig, int>();
            var stored = new List<TypeSig>[locals.Length];
            evidence = stored;

            void Push(TypeSig type) => stack.Push(type);

            TypeSig Pop() => stack.Count == 0 ? null : stack.Pop();

            Instruction Emit(OpCode opCode, object operand = null)
            {
                var instruction = new Instruction(opCode, operand);
                code.Add(instruction);
                return instruction;
            }

            void Note(int local, TypeSig type) => (stored[local] ??= new List<TypeSig>()).Add(type);

            // The address of a local tells its type when it is used as the address of a T.
            void NotePointee(TypeSig address, TypeSig type)
            {
                if (address != null && type != null && !type.ContainsGenericParameter &&
                    addressOf.TryGetValue(address, out var local))
                    Note(local, type);
            }

            void NoteInstance(TypeSig instance, IMemberRef member)
            {
                if (TypeSigOf(member.DeclaringType) is { IsValueType: true } type)
                    NotePointee(instance, type);
            }

            // Emits a box when a value type is stored into a reference typed location.
            void Coerce(TypeSig value, TypeSig location)
            {
                if (value is { IsValueType: true } && location != null &&
                    (location.ElementType is ElementType.Object or ElementType.Class ||
                     location.IsGenericInstanceType && !location.IsValueType))
                    Emit(OpCodes.Box, value.ToTypeDefOrRef());
            }

            void Flow(int index)
            {
                if (!entryStacks.ContainsKey(index))
                    entryStacks[index] = stack.ToArray();
            }

            void Branch(OpCode opCode, int index)
            {
                Flow(index);
                pendingBranches.Add((Emit(opCode), index));
            }

            foreach (var instruction in vmMethod.Instructions)
            {
                var startIndex = code.Count;
                if (handlerStacks.TryGetValue(instruction.Index, out var entry))
                    stack = new Stack<TypeSig>(entry);
                else if (!reachable)
                    stack = entryStacks.TryGetValue(instruction.Index, out entry)
                        ? new Stack<TypeSig>(Enumerable.Reverse(entry))
                        : new Stack<TypeSig>();
                else if (entryStacks.TryGetValue(instruction.Index, out entry) && entry.Length == stack.Count)
                    stack = new Stack<TypeSig>(stack.Zip(entry, Merge).Reverse());
                reachable = true;

                if ((instruction.Direct ?? VmOps.Direct(instruction.Op)) is { } direct)
                {
                    TranslateDirect(instruction, direct);
                    labels[instruction.Index] = code[startIndex];
                    continue;
                }

                switch (instruction.Op)
                {
                    case 166: // ldc.i4
                        Emit(OpCodes.Ldc_I4, Constant<int>(instruction));
                        Push(_module.CorLibTypes.Int32);
                        break;
                    case 63: // ldc.i8
                        Emit(OpCodes.Ldc_I8, Constant<long>(instruction));
                        Push(_module.CorLibTypes.Int64);
                        break;
                    case 78: // ldc.r4
                        Emit(OpCodes.Ldc_R4, Constant<float>(instruction));
                        Push(_module.CorLibTypes.Single);
                        break;
                    case 71: // ldc.r8
                        Emit(OpCodes.Ldc_R8, Constant<double>(instruction));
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
                        Push(parameter.Type);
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
                        Push(new ByRefSig(parameter.Type));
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
                        Note(local.Index, valueType);
                        Coerce(valueType, local.Type);
                        Emit(OpCodes.Stloc, local);
                        // A value type in an object slot was just boxed: what is loaded later is an object.
                        concrete[local.Index] = valueType == Null || valueType is { IsValueType: true } ? null : valueType;
                        break;
                    }
                    case 152: // ldloca
                    {
                        var local = GetLocal(body, AsInt(instruction.Operand));
                        Emit(OpCodes.Ldloca, local);
                        var address = new ByRefSig(local.Type);
                        addressOf[address] = local.Index;
                        Push(address);
                        break;
                    }

                    case 117: // call
                    case 90: // callvirt
                    {
                        var callee = ResolveMethod(instruction.Operand);
                        var parameters = callee.MethodSig.Params;
                        for (var i = parameters.Count - 1; i >= 0; i--)
                            NotePointee(Pop(), (parameters[i] as ByRefSig)?.Next);
                        // A non-virtual call to an instance method (base calls, struct methods) also takes 'this'.
                        if (callee.MethodSig.HasThis)
                            NoteInstance(Pop(), callee);

                        Emit(instruction.Op == 90 && callee.MethodSig.HasThis ? OpCodes.Callvirt : OpCodes.Call, callee);
                        if (callee.MethodSig.RetType.ElementType != ElementType.Void)
                            Push(Instantiate(callee.MethodSig.RetType, callee));
                        break;
                    }
                    case 88: // newobj
                    {
                        var ctor = ResolveMethod(instruction.Operand);
                        for (var i = 0; i < ctor.MethodSig.Params.Count; i++)
                            Pop();

                        Emit(OpCodes.Newobj, ctor);
                        Push(TypeSigOf(ctor.DeclaringType));
                        break;
                    }
                    case 42: // ldfld
                    {
                        var field = ResolveField(instruction.Operand);
                        NoteInstance(Pop(), field);
                        Emit(OpCodes.Ldfld, field);
                        Push(Instantiate(field.FieldSig.Type, field));
                        break;
                    }
                    case 26: // ldflda
                    {
                        var field = ResolveField(instruction.Operand);
                        NoteInstance(Pop(), field);
                        Emit(OpCodes.Ldflda, field);
                        Push(new ByRefSig(Instantiate(field.FieldSig.Type, field)));
                        break;
                    }
                    case 129: // stfld
                    {
                        var field = ResolveField(instruction.Operand);
                        var valueType = Pop();
                        NoteInstance(Pop(), field);
                        Coerce(valueType, Instantiate(field.FieldSig.Type, field));
                        Emit(OpCodes.Stfld, field);
                        break;
                    }
                    case 126: // ldsfld
                    {
                        var field = ResolveField(instruction.Operand);
                        Emit(OpCodes.Ldsfld, field);
                        Push(Instantiate(field.FieldSig.Type, field));
                        break;
                    }
                    case 80: // ldsflda
                    {
                        var field = ResolveField(instruction.Operand);
                        Emit(OpCodes.Ldsflda, field);
                        Push(new ByRefSig(Instantiate(field.FieldSig.Type, field)));
                        break;
                    }
                    case 153: // stsfld
                    {
                        var field = ResolveField(instruction.Operand);
                        Coerce(Pop(), Instantiate(field.FieldSig.Type, field));
                        Emit(OpCodes.Stsfld, field);
                        break;
                    }

                    case 60: // ldtoken
                    {
                        var token = Resolve<IMDTokenProvider>(instruction.Operand);
                        Emit(OpCodes.Ldtoken, token);
                        Push(new ValueTypeSig(_module.CorLibTypes.GetTypeRef("System",
                            token is ITypeDefOrRef ? "RuntimeTypeHandle" :
                            token is IField { IsField: true } ? "RuntimeFieldHandle" : "RuntimeMethodHandle")));
                        break;
                    }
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
                        var type = ResolveType(instruction.Operand);
                        Pop();
                        Emit(OpCodes.Newarr, type);
                        Push(new SZArraySig(TypeSigOf(type)));
                        break;
                    }
                    case 157: // ldelema
                    {
                        var type = ResolveType(instruction.Operand);
                        Pop();
                        Pop();
                        Emit(OpCodes.Ldelema, type);
                        Push(new ByRefSig(TypeSigOf(type)));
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
                        var type = ResolveType(instruction.Operand);
                        Pop();
                        Pop();
                        Emit(OpCodes.Ldelem, type);
                        Push(TypeSigOf(type));
                        break;
                    }
                    case 134: // ldelem.any with the array's element type
                    {
                        Pop();
                        var elementType = ElementTypeOf(Pop()) ?? _module.CorLibTypes.Object;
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
                        var elementType = ElementTypeOf(Pop()) ??
                                          (valueType == Null ? null : valueType) ?? _module.CorLibTypes.Object;
                        Coerce(valueType, elementType);
                        Emit(OpCodes.Stelem, elementType.ToTypeDefOrRef());
                        break;
                    }
                    case 83: // stelem with an explicit type token
                    {
                        var type = ResolveType(instruction.Operand);
                        var valueType = Pop();
                        Pop();
                        Pop();
                        Coerce(valueType, TypeSigOf(type));
                        Emit(OpCodes.Stelem, type);
                        break;
                    }

                    case 14: // ldobj
                    {
                        var type = ResolveType(instruction.Operand);
                        NotePointee(Pop(), TypeSigOf(type));
                        Emit(OpCodes.Ldobj, type);
                        Push(TypeSigOf(type));
                        break;
                    }
                    case 155: // stobj
                    {
                        var type = ResolveType(instruction.Operand);
                        var valueType = Pop();
                        NotePointee(Pop(), TypeSigOf(type));
                        Coerce(valueType, TypeSigOf(type));
                        Emit(OpCodes.Stobj, type);
                        break;
                    }
                    case 38: // initobj
                    {
                        var type = ResolveType(instruction.Operand);
                        NotePointee(Pop(), TypeSigOf(type));
                        Emit(OpCodes.Initobj, type);
                        break;
                    }

                    case 49: // stind.i1/i2/i4/i8/ref share one handler: the address decides
                    case 73:
                    case 94:
                    case 139:
                    case 149:
                    {
                        var valueType = Pop();
                        var address = Pop();
                        NotePointee(address, valueType == Null ? null : valueType);
                        var type = ElementTypeOf(address) ?? valueType;
                        Coerce(valueType, type);
                        if (StindFor(type) is { } stind)
                            Emit(stind);
                        else
                            Emit(OpCodes.Stobj, type.ToTypeDefOrRef());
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
                        Push(Null);
                        break;
                    case 102: // ckfinite
                        Emit(OpCodes.Ckfinite);
                        break;

                    case 40: Pop(); Branch(OpCodes.Brfalse, AsInt(instruction.Operand)); break;
                    case 142: Pop(); Branch(OpCodes.Brtrue, AsInt(instruction.Operand)); break;
                    case 100:
                        Branch(OpCodes.Br, AsInt(instruction.Operand));
                        reachable = false;
                        break;
                    case 158:
                        stack.Clear();
                        Branch(OpCodes.Leave, AsInt(instruction.Operand));
                        reachable = false;
                        break;

                    case 13: // switch
                    {
                        Pop();
                        var targets = Constant<int[]>(instruction);
                        foreach (var index in targets)
                            Flow(index);
                        pendingSwitches.Add((Emit(OpCodes.Switch), targets));
                        break;
                    }

                    case 41: // ret
                        if (target.MethodSig.RetType.ElementType != ElementType.Void)
                            Coerce(Pop(), target.MethodSig.RetType);
                        Emit(OpCodes.Ret);
                        reachable = false;
                        break;
                    case 77: // rethrow
                        Emit(OpCodes.Rethrow);
                        reachable = false;
                        break;
                    case 165: // throw
                        Emit(OpCodes.Throw);
                        reachable = false;
                        break;
                    case 160: // endfinally
                        Emit(OpCodes.Endfinally);
                        reachable = false;
                        break;
                    case 55: // endfilter
                        Emit(OpCodes.Endfilter);
                        reachable = false;
                        break;

                    case 68: // initblk
                    case 107: // cpblk
                        Pop();
                        Pop();
                        Pop();
                        Emit(instruction.Op == 68 ? OpCodes.Initblk : OpCodes.Cpblk);
                        break;
                    case 120: // localloc
                        Pop();
                        Emit(OpCodes.Localloc);
                        Push(_module.CorLibTypes.IntPtr);
                        break;
                    case 57: // isinst
                    {
                        var type = ResolveType(instruction.Operand);
                        Pop();
                        Emit(OpCodes.Isinst, type);
                        Push(TypeSigOf(type) is { IsValueType: false } result ? result : _module.CorLibTypes.Object);
                        break;
                    }
                    case 109: // unbox.any (on a reference type the same as castclass)
                    {
                        var type = ResolveType(instruction.Operand);
                        Pop();
                        Emit(OpCodes.Unbox_Any, type);
                        Push(TypeSigOf(type));
                        break;
                    }
                    case 5:
                    {
                        // The handler unwraps its operand without looking at the type, which serves unbox and
                        // castclass alike. Only one of the two is valid for any given type.
                        var type = ResolveType(instruction.Operand);
                        if (type is TypeRef reference && reference.Resolve() == null)
                            throw new VirtualizationException(
                                $"cannot tell unbox from castclass: {type.FullName} is not resolvable");
                        var signature = TypeSigOf(type);
                        Pop();
                        Emit(signature.IsValueType ? OpCodes.Unbox : OpCodes.Castclass, type);
                        Push(signature.IsValueType ? new ByRefSig(signature) : signature);
                        break;
                    }

                    case 16: case 30: case 65: case 91: case 124: case 162: case 171:
                        TranslateNop(instruction);
                        break;

                    default:
                        throw new VirtualizationException(
                            $"unsupported VM opcode {instruction.Op} ({VmOps.Name(instruction.Op)}) at instruction {instruction.Index}");
                }

                labels[instruction.Index] = code[startIndex];
            }

            Instruction Target(int index) => labels.TryGetValue(index, out var instruction)
                ? instruction
                : throw new VirtualizationException($"branch to instruction {index}, which does not exist");

            // One past the last instruction: dnlib uses null for "end of the method".
            Instruction Boundary(int index) => index >= vmMethod.Instructions.Count ? null : Target(index);

            foreach (var (branch, index) in pendingBranches)
                branch.Operand = Target(index);
            foreach (var (switchInstruction, targets) in pendingSwitches)
                switchInstruction.Operand = targets.Select(Target).ToArray();

            foreach (var handler in vmMethod.Handlers)
            {
                var type = handler.Kind switch
                {
                    0 => ExceptionHandlerType.Catch,
                    1 => ExceptionHandlerType.Filter,
                    2 => ExceptionHandlerType.Finally,
                    _ => ExceptionHandlerType.Fault
                };

                body.ExceptionHandlers.Add(new ExceptionHandler(type)
                {
                    TryStart = Target(handler.TryStart),
                    TryEnd = Boundary(handler.TryEnd + 1),
                    HandlerStart = Target(handler.HandlerStart),
                    HandlerEnd = Boundary(handler.HandlerEnd + 1),
                    CatchType = type == ExceptionHandlerType.Catch ? ResolveType(handler.Extra) : null,
                    FilterStart = type == ExceptionHandlerType.Filter ? Target(handler.Extra) : null
                });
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

            void TranslateDirect(VmInstruction instruction, OpCode opCode)
            {
                if (opCode.Code == Code.Box)
                {
                    Pop();
                    Emit(opCode, ResolveType(instruction.Operand));
                    Push(_module.CorLibTypes.Object);
                }
                else if (opCode.OperandType == OperandType.InlineBrTarget)
                {
                    Pop();
                    Pop();
                    Branch(opCode, AsInt(instruction.Operand));
                }
                else if (opCode.Name.StartsWith("stind.", StringComparison.Ordinal))
                {
                    Pop();
                    NotePointee(Pop(), ResultType(opCode));
                    Emit(opCode);
                }
                else if (opCode.Code == Code.Ldind_Ref)
                {
                    var type = ElementTypeOf(Pop());
                    Emit(opCode);
                    Push(type ?? _module.CorLibTypes.Object);
                }
                else if (opCode.StackBehaviourPop == StackBehaviour.Pop1_pop1)
                {
                    var right = Pop();
                    var left = Pop();
                    Emit(opCode);
                    Push(opCode.Code is Code.Ceq or Code.Clt or Code.Clt_Un or Code.Cgt or Code.Cgt_Un
                        ? _module.CorLibTypes.Boolean
                        : ArithmeticResult(left, opCode.Code is Code.Shl or Code.Shr or Code.Shr_Un ? left : right));
                }
                else if (opCode.Code is Code.Neg or Code.Not)
                {
                    var operand = Pop();
                    Emit(opCode);
                    Push(ArithmeticResult(operand, operand));
                }
                else // conv.*, ldind.*
                {
                    Pop();
                    Emit(opCode);
                    Push(ResultType(opCode));
                }
            }

            // The VM needs no castclass and no constrained prefix, so both are no-ops to it. The type token they
            // carried is still there, and what is on the stack tells which one it was.
            void TranslateNop(VmInstruction instruction)
            {
                var next = instruction.Index + 1 < vmMethod.Instructions.Count
                    ? vmMethod.Instructions[instruction.Index + 1]
                    : null;
                if (instruction.Operand is not int token || (token >> 24) is not (0x01 or 0x02 or 0x1B) ||
                    TryResolve(token) is not ITypeDefOrRef type)
                {
                    Emit(OpCodes.Nop);
                    return;
                }

                var signature = TypeSigOf(type);
                if (next is { Direct: null, Op: 90 } && TryResolve(AsInt(next.Operand)) is IMethod { MethodSig: { } called } &&
                    stack.Count > called.Params.Count &&
                    stack.ElementAt(called.Params.Count) is ByRefSig instance)
                {
                    NotePointee(instance, signature);
                    Emit(OpCodes.Constrained, type);
                }
                else if (!signature.IsValueType && !signature.IsGenericParameter && stack.Count > 0 &&
                         stack.Peek() is not (ByRefSig or { IsValueType: true }))
                {
                    Pop();
                    Emit(OpCodes.Castclass, type);
                    Push(signature);
                }
                else
                    Emit(OpCodes.Nop);
            }

            void Ldelem(OpCode opCode, TypeSig elementType)
            {
                Pop();
                Pop();
                Emit(opCode);
                Push(elementType);
            }
        }

        /// <summary>
        ///     Gives slots declared as object the type of what the code keeps in them, which is what the original
        ///     IL declared. A slot stays object when that is unknown or not one single type.
        /// </summary>
        private static bool InferLocalTypes(TypeSig[] locals, List<TypeSig>[] evidence)
        {
            var changed = false;
            for (var i = 0; i < locals.Length; i++)
            {
                var isByRef = locals[i] is ByRefSig;
                if ((isByRef ? locals[i].Next : locals[i]).ElementType != ElementType.Object ||
                    evidence[i] == null || evidence[i].Contains(null))
                    continue;

                var types = evidence[i].Where(x => x != Null).Select(x => x.RemovePinnedAndModifiers())
                    .GroupBy(x => x.FullName).Select(x => x.First()).ToList();
                // Constants assigned to an enum slot are plain integers.
                if (types.Count > 1 && types.All(x => x.IsValueType))
                    types.RemoveAll(x => x.IsPrimitive);
                if (types.Count != 1 || types[0] is ByRefSig != isByRef || types[0].FullName == locals[i].FullName)
                    continue;

                locals[i] = types[0];
                changed = true;
            }

            return changed;
        }

        /// <summary>Marks "null" on the type stack: it fits every reference type and says nothing about a slot.</summary>
        private static readonly TypeSig Null = new SentinelSig();

        private static TypeSig Merge(TypeSig a, TypeSig b)
        {
            if (a == null || b == null)
                return null;
            if (a == Null)
                return b;
            return b == Null || a.FullName == b.FullName || a.IsValueType && b.IsValueType ? a : null;
        }

        /// <summary>Type of the value a conv.*, ldind.* or stind.* works with, taken from the end of its name.</summary>
        private TypeSig ResultType(OpCode opCode)
        {
            var name = opCode.Name.EndsWith(".un", StringComparison.Ordinal)
                ? opCode.Name.Substring(0, opCode.Name.Length - 3)
                : opCode.Name;
            var corlib = _module.CorLibTypes;
            return name.Substring(name.LastIndexOf('.') + 1) switch
            {
                "i1" => corlib.SByte,
                "u1" => corlib.Byte,
                "i2" => corlib.Int16,
                "u2" => corlib.UInt16,
                "i4" => corlib.Int32,
                "u4" => corlib.UInt32,
                "i8" => corlib.Int64,
                "u8" => corlib.UInt64,
                "i" => corlib.IntPtr,
                "u" => corlib.UIntPtr,
                "r4" => corlib.Single,
                "r" or "r8" => corlib.Double,
                _ => null
            };
        }

        /// <summary>Result of an arithmetic operator: the wider operand; null when it is not a plain number.</summary>
        private TypeSig ArithmeticResult(TypeSig left, TypeSig right)
        {
            if (left is not { IsValueType: true } || right is not { IsValueType: true })
                return null;
            foreach (var wide in new[]
                     {
                         ElementType.R8, ElementType.R4, ElementType.I8, ElementType.U8, ElementType.I, ElementType.U
                     })
                if (left.ElementType == wide || right.ElementType == wide)
                    return left.ElementType == wide ? left : right;
            return left.ElementType is ElementType.U4 or ElementType.ValueType ? left : _module.CorLibTypes.Int32;
        }

        /// <summary>Replaces the generic parameters in a member's signature by the arguments of its reference.</summary>
        private static TypeSig Instantiate(TypeSig type, IMemberRef member) =>
            type.ContainsGenericParameter
                ? GenericArgsSubstitutor.Create(type,
                    ((member.DeclaringType as TypeSpec)?.TypeSig as GenericInstSig)?.GenericArguments,
                    (member as MethodSpec)?.GenericInstMethodSig?.GenericArguments)
                : type;

        private static T Constant<T>(VmInstruction instruction) => instruction.Operand is T value
            ? value
            : throw new VirtualizationException(
                $"instruction {instruction.Index} ({VmOps.Name(instruction.Op)}) has no {typeof(T).Name} operand");

        private static int AsInt(object operand) => operand is int value
            ? value
            : throw new VirtualizationException("an instruction lacks its integer operand");

        private static TypeSig ElementTypeOf(TypeSig type) => type switch
        {
            SZArraySig array => array.Next,
            ArraySig array => array.Next,
            ByRefSig byRef => byRef.Next,
            _ => null
        };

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

        /// <summary>The stind for a location of this type; null when it takes a stobj (structs, enums, generics).</summary>
        private static OpCode StindFor(TypeSig type) => type?.ElementType switch
        {
            ElementType.Boolean or ElementType.I1 or ElementType.U1 => OpCodes.Stind_I1,
            ElementType.Char or ElementType.I2 or ElementType.U2 => OpCodes.Stind_I2,
            ElementType.I4 or ElementType.U4 => OpCodes.Stind_I4,
            ElementType.I8 or ElementType.U8 => OpCodes.Stind_I8,
            ElementType.R4 => OpCodes.Stind_R4,
            ElementType.R8 => OpCodes.Stind_R8,
            ElementType.I or ElementType.U => OpCodes.Stind_I,
            ElementType.Var or ElementType.MVar => null,
            _ => type is { IsValueType: true } ? null : OpCodes.Stind_Ref
        };

        /// <summary>
        ///     Without a string pool the operand indexes the module's #US heap. The VM throws for an index that
        ///     does not exist; so does this, rather than putting an empty string into the output.
        /// </summary>
        private string ResolveString(int index)
        {
            var text = _vm.Strings.Count > 0
                ? index >= 0 && index < _vm.Strings.Count ? _vm.Strings[index] : null
                : _module.USStream?.Read((uint)index & 0x00FFFFFF);
            return text ?? throw new VirtualizationException($"string {index} does not exist");
        }

        private IMDTokenProvider TryResolve(int token)
        {
            try
            {
                return _module.ResolveToken((uint)token, _genericContext);
            }
            catch
            {
                return null;
            }
        }

        private T Resolve<T>(object operand) where T : class => TryResolve(AsInt(operand)) as T ??
            throw new VirtualizationException($"cannot resolve token 0x{AsInt(operand):X8} as {typeof(T).Name}");

        private IMethod ResolveMethod(object operand) => Resolve<IMethod>(operand) is { MethodSig: not null } method
            ? method
            : throw new VirtualizationException($"token 0x{AsInt(operand):X8} is not a method");

        private IField ResolveField(object operand) => Resolve<IField>(operand) is { FieldSig: not null } field
            ? field
            : throw new VirtualizationException($"token 0x{AsInt(operand):X8} is not a field");

        private ITypeDefOrRef ResolveType(object operand) => Resolve<ITypeDefOrRef>(operand);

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
