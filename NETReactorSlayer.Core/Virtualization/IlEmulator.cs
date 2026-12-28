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
using System.Text;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace NETReactorSlayer.Core.Virtualization
{
    /// <summary>Raised when the emulator hits something it cannot model.</summary>
    internal sealed class EmulationException : Exception
    {
        public EmulationException(string message) : base(message)
        {
        }
    }

    /// <summary>An instance of a type from the emulated assembly. Fields live in a dictionary.</summary>
    internal sealed class EmulatedObject
    {
        public EmulatedObject(TypeDef type) => Type = type;

        public TypeDef Type { get; }
        public Dictionary<FieldDef, object> Fields { get; } = new();
    }

    /// <summary>
    ///     A small IL interpreter. It exists so the string pool that NET Reactor's code-virtualization
    ///     initialiser builds at run time can be rebuilt statically: the (now devirtualized) initialiser
    ///     is executed against the embedded resource, and the resulting byte[] is used to inline every
    ///     string read. Only the subset of IL these routines use is supported; anything else raises
    ///     <see cref="EmulationException" /> instead of silently producing wrong data.
    /// </summary>
    internal sealed class IlEmulator
    {
        // A string pool of a few megabytes costs a couple of hundred steps per four bytes.
        private const long MaxSteps = 2_000_000_000;
        private const int MaxDepth = 64;

        private readonly ModuleDef _module;
        private readonly Dictionary<FieldDef, object> _statics = new();
        private int _depth;
        private long _steps;

        public IlEmulator(ModuleDef module) => _module = module;

        public ModuleDef Module => _module;

        public IReadOnlyDictionary<FieldDef, object> Statics => _statics;

        public void SetStatic(FieldDef field, object value) => _statics[field] = value;

        public object Interpret(MethodDef method, object instance, params object[] args)
        {
            if (method?.Body == null)
                throw new EmulationException($"method {method?.FullName} has no body");

            if (_depth >= MaxDepth)
                throw new EmulationException($"call depth limit reached in {method.FullName}");
            // The step budget is per top-level call: one emulator serves the pool build and then every
            // string read, and a shared budget made all later reads fail once it ran out.
            if (_depth == 0)
                _steps = 0;
            _depth++;
            try
            {
                return Run(method, instance, args);
            }
            finally
            {
                _depth--;
            }
        }

        private object Run(MethodDef method, object instance, object[] args)
        {
            var body = method.Body;
            var instructions = body.Instructions;
            var locals = new object[body.Variables.Count];
            var stack = new Stack<object>();

            // IL argument slot 0 is 'this' for instance methods.
            if (method.MethodSig.HasThis && instance == null)
                throw new EmulationException($"{method.FullName} was called on null");
            var arguments = method.MethodSig.HasThis ? new[] { instance }.Concat(args).ToArray() : args;

            var labels = new Dictionary<Instruction, int>();
            for (var i = 0; i < instructions.Count; i++)
                labels[instructions[i]] = i;

            var pc = 0;
            while (pc < instructions.Count)
            {
                if (++_steps > MaxSteps)
                    throw new EmulationException("step limit reached");

                var instruction = instructions[pc++];
                switch (instruction.OpCode.Code)
                {
                    case Code.Nop:
                    case Code.Break:
                        break;

                    case Code.Ldarg_0: stack.Push(Arg(0)); break;
                    case Code.Ldarg_1: stack.Push(Arg(1)); break;
                    case Code.Ldarg_2: stack.Push(Arg(2)); break;
                    case Code.Ldarg_3: stack.Push(Arg(3)); break;
                    case Code.Ldarg:
                    case Code.Ldarg_S:
                        stack.Push(Arg(((Parameter)instruction.Operand).Index));
                        break;
                    case Code.Ldarga:
                    case Code.Ldarga_S:
                        throw new EmulationException("ldarga is not supported");
                    case Code.Starg:
                        arguments[((Parameter)instruction.Operand).Index] = stack.Pop();
                        break;
                    case Code.Starg_S:
                        arguments[((Parameter)instruction.Operand).Index] = stack.Pop();
                        break;

                    case Code.Ldloc_0: stack.Push(locals[0]); break;
                    case Code.Ldloc_1: stack.Push(locals[1]); break;
                    case Code.Ldloc_2: stack.Push(locals[2]); break;
                    case Code.Ldloc_3: stack.Push(locals[3]); break;
                    case Code.Ldloc:
                    case Code.Ldloc_S:
                        stack.Push(locals[((Local)instruction.Operand).Index]);
                        break;
                    case Code.Stloc_0: locals[0] = stack.Pop(); break;
                    case Code.Stloc_1: locals[1] = stack.Pop(); break;
                    case Code.Stloc_2: locals[2] = stack.Pop(); break;
                    case Code.Stloc_3: locals[3] = stack.Pop(); break;
                    case Code.Stloc:
                    case Code.Stloc_S:
                        locals[((Local)instruction.Operand).Index] = stack.Pop();
                        break;
                    case Code.Ldloca:
                    case Code.Ldloca_S:
                        throw new EmulationException("ldloca is not supported");

                    case Code.Ldc_I4_M1: stack.Push(-1); break;
                    case Code.Ldc_I4_0: stack.Push(0); break;
                    case Code.Ldc_I4_1: stack.Push(1); break;
                    case Code.Ldc_I4_2: stack.Push(2); break;
                    case Code.Ldc_I4_3: stack.Push(3); break;
                    case Code.Ldc_I4_4: stack.Push(4); break;
                    case Code.Ldc_I4_5: stack.Push(5); break;
                    case Code.Ldc_I4_6: stack.Push(6); break;
                    case Code.Ldc_I4_7: stack.Push(7); break;
                    case Code.Ldc_I4_8: stack.Push(8); break;
                    case Code.Ldc_I4_S: stack.Push((int)(sbyte)instruction.Operand); break;
                    case Code.Ldc_I4: stack.Push((int)instruction.Operand); break;
                    case Code.Ldc_I8: stack.Push((long)instruction.Operand); break;
                    case Code.Ldc_R4: stack.Push((float)instruction.Operand); break;
                    case Code.Ldc_R8: stack.Push((double)instruction.Operand); break;
                    case Code.Ldstr: stack.Push((string)instruction.Operand); break;
                    case Code.Ldnull: stack.Push(null); break;

                    case Code.Dup:
                    {
                        var value = stack.Pop();
                        stack.Push(value);
                        stack.Push(value);
                        break;
                    }
                    case Code.Pop: stack.Pop(); break;

                    case Code.Ldsfld:
                    {
                        var field = ((IField)instruction.Operand).ResolveFieldDef();
                        _statics.TryGetValue(field ?? throw new EmulationException("unresolved static field"),
                            out var value);
                        stack.Push(value);
                        break;
                    }
                    case Code.Stsfld:
                    {
                        var field = ((IField)instruction.Operand).ResolveFieldDef();
                        _statics[field ?? throw new EmulationException("unresolved static field")] = stack.Pop();
                        break;
                    }
                    case Code.Ldfld:
                    {
                        var field = ((IField)instruction.Operand).ResolveFieldDef();
                        var target = stack.Pop();
                        stack.Push(GetField(target, field));
                        break;
                    }
                    case Code.Stfld:
                    {
                        var field = ((IField)instruction.Operand).ResolveFieldDef();
                        var value = stack.Pop();
                        var target = stack.Pop();
                        SetField(target, field, value);
                        break;
                    }
                    case Code.Ldflda:
                    case Code.Ldsflda:
                        throw new EmulationException("address-of-field is not supported");

                    case Code.Newarr:
                    {
                        var count = AsInt32(stack.Pop());
                        var elementType = ((ITypeDefOrRef)instruction.Operand).FullName;
                        stack.Push(CreateArray(elementType, count));
                        break;
                    }
                    case Code.Ldlen:
                        stack.Push(((Array)stack.Pop()).Length);
                        break;

                    case Code.Ldelem_I1: stack.Push((int)(sbyte)Element(stack, true)); break;
                    case Code.Ldelem_U1: stack.Push((int)(byte)Element(stack, true)); break;
                    case Code.Ldelem_I2: stack.Push((int)(short)Element(stack, true)); break;
                    case Code.Ldelem_U2: stack.Push((int)(ushort)Element(stack, true)); break;
                    case Code.Ldelem_I4: stack.Push((int)Element(stack, true)); break;
                    case Code.Ldelem_U4: stack.Push(unchecked((int)(uint)Element(stack, true))); break;
                    case Code.Ldelem_I8: stack.Push((long)Element(stack, true)); break;
                    case Code.Ldelem_R4: stack.Push((float)Element(stack, true)); break;
                    case Code.Ldelem_R8: stack.Push((double)Element(stack, true)); break;
                    case Code.Ldelem_Ref:
                    case Code.Ldelem: // == Ldelem_Any
                        stack.Push(Element(stack));
                        break;

                    case Code.Stelem_I1:
                    case Code.Stelem_I2:
                    case Code.Stelem_I4:
                    case Code.Stelem_I8:
                    case Code.Stelem_R4:
                    case Code.Stelem_R8:
                    case Code.Stelem_Ref:
                    case Code.Stelem: // == Stelem_Any
                    {
                        var value = stack.Pop();
                        var index = AsInt32(stack.Pop());
                        var array = (Array)stack.Pop();
                        array.SetValue(ConvertTo(array.GetType().GetElementType(), value), index);
                        break;
                    }

                    case Code.Ldelema: // == Ldelema_Any
                    case Code.Ldobj:
                    case Code.Stobj:
                    case Code.Initobj:
                        throw new EmulationException($"{instruction.OpCode.Name} is not supported");

                    case Code.Newobj:
                    {
                        var ctor = (IMethod)instruction.Operand;
                        var parameters = PopArguments(stack, ctor.MethodSig?.Params.Count ?? 0);
                        stack.Push(Construct(ctor, parameters));
                        break;
                    }

                    case Code.Call:
                    case Code.Callvirt:
                    {
                        var callee = (IMethod)instruction.Operand;
                        var parameterCount = callee.MethodSig?.Params.Count ?? 0;
                        var parameters = PopArguments(stack, parameterCount);
                        object callInstance = null;
                        if (callee.MethodSig?.HasThis == true)
                            callInstance = stack.Pop();

                        var result = Invoke(callee, callInstance, parameters);
                        if (callee.MethodSig?.RetType.ElementType != ElementType.Void)
                            stack.Push(result);
                        break;
                    }

                    case Code.Ret:
                        if (method.MethodSig.RetType.ElementType == ElementType.Void || stack.Count == 0)
                            return null;
                        return stack.Pop();

                    case Code.Br:
                    case Code.Br_S:
                        pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Leave:
                    case Code.Leave_S:
                        stack.Clear();
                        pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Brtrue:
                    case Code.Brtrue_S:
                        if (IsTrue(stack.Pop()))
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Brfalse:
                    case Code.Brfalse_S:
                        if (!IsTrue(stack.Pop()))
                            pc = labels[(Instruction)instruction.Operand];
                        break;

                    case Code.Beq:
                    case Code.Beq_S:
                        if (CompareOperands(stack) == 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Bne_Un:
                    case Code.Bne_Un_S:
                        if (CompareOperands(stack) != 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Blt:
                    case Code.Blt_S:
                        if (CompareOperands(stack) < 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Bgt:
                    case Code.Bgt_S:
                        if (CompareOperands(stack) > 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Ble:
                    case Code.Ble_S:
                        if (CompareOperands(stack) <= 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Bge:
                    case Code.Bge_S:
                        if (CompareOperands(stack) >= 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Blt_Un:
                    case Code.Blt_Un_S:
                        if (CompareUnsigned(stack) < 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Bgt_Un:
                    case Code.Bgt_Un_S:
                        if (CompareUnsigned(stack) > 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Ble_Un:
                    case Code.Ble_Un_S:
                        if (CompareUnsigned(stack) <= 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Bge_Un:
                    case Code.Bge_Un_S:
                        if (CompareUnsigned(stack) >= 0)
                            pc = labels[(Instruction)instruction.Operand];
                        break;
                    case Code.Switch:
                    {
                        var value = AsInt32(stack.Pop());
                        var targets = (Instruction[])instruction.Operand;
                        if (value >= 0 && value < targets.Length)
                            pc = labels[targets[value]];
                        break;
                    }

                    case Code.Ceq:
                        stack.Push(CompareOperands(stack) == 0 ? 1 : 0);
                        break;
                    case Code.Cgt:
                        stack.Push(CompareOperands(stack) > 0 ? 1 : 0);
                        break;
                    case Code.Clt:
                        stack.Push(CompareOperands(stack) < 0 ? 1 : 0);
                        break;

                    case Code.Cgt_Un:
                        stack.Push(CompareUnsigned(stack) > 0 ? 1 : 0);
                        break;
                    case Code.Clt_Un:
                        stack.Push(CompareUnsigned(stack) < 0 ? 1 : 0);
                        break;

                    case Code.Add: Arithmetic(stack, (a, b) => unchecked(a + b)); break;
                    case Code.Sub: Arithmetic(stack, (a, b) => unchecked(a - b)); break;
                    case Code.Mul: Arithmetic(stack, (a, b) => unchecked(a * b)); break;
                    case Code.Div: Arithmetic(stack, (a, b) => a / b); break;
                    case Code.Rem: Arithmetic(stack, (a, b) => a % b); break;
                    case Code.And: Arithmetic(stack, (a, b) => a & b); break;
                    case Code.Or: Arithmetic(stack, (a, b) => a | b); break;
                    case Code.Xor: Arithmetic(stack, (a, b) => a ^ b); break;
                    case Code.Shl: Shift(stack, (a, b) => a << b, (a, b) => a << b); break;
                    case Code.Shr: Shift(stack, (a, b) => a >> b, (a, b) => a >> b); break;
                    case Code.Shr_Un:
                        Shift(stack, (a, b) => unchecked((int)((uint)a >> b)), (a, b) => unchecked((long)((ulong)a >> b)));
                        break;
                    case Code.Add_Ovf: Arithmetic(stack, (a, b) => checked(a + b), true); break;
                    case Code.Sub_Ovf: Arithmetic(stack, (a, b) => checked(a - b), true); break;
                    case Code.Mul_Ovf: Arithmetic(stack, (a, b) => checked(a * b), true); break;
                    case Code.Div_Un:
                    {
                        var right = stack.Pop();
                        var left = stack.Pop();
                        var wide = left is long or ulong || right is long or ulong;
                        var divisor = AsUInt64(right);
                        var result = unchecked((long)(AsUInt64(left) / divisor));
                        if (wide)
                            stack.Push(result);
                        else
                            stack.Push(unchecked((int)result));
                        break;
                    }
                    case Code.Rem_Un:
                    {
                        var right = stack.Pop();
                        var left = stack.Pop();
                        var wide = left is long or ulong || right is long or ulong;
                        var divisor = AsUInt64(right);
                        var result = unchecked((long)(AsUInt64(left) % divisor));
                        if (wide)
                            stack.Push(result);
                        else
                            stack.Push(unchecked((int)result));
                        break;
                    }
                    case Code.Neg:
                    {
                        var value = stack.Pop();
                        stack.Push(value is long or ulong ? unchecked(-AsInt64(value)) : unchecked(-AsInt32(value)));
                        break;
                    }
                    case Code.Not:
                    {
                        var value = stack.Pop();
                        stack.Push(value is long or ulong ? ~AsInt64(value) : ~AsInt32(value));
                        break;
                    }

                    case Code.Conv_I1: stack.Push((int)unchecked((sbyte)AsInt64(stack.Pop()))); break;
                    case Code.Conv_I2: stack.Push((int)unchecked((short)AsInt64(stack.Pop()))); break;
                    case Code.Conv_I4: stack.Push(unchecked((int)AsInt64(stack.Pop()))); break;
                    case Code.Conv_I8: stack.Push(AsInt64(stack.Pop())); break;
                    case Code.Conv_U1: stack.Push((int)unchecked((byte)AsInt64(stack.Pop()))); break;
                    case Code.Conv_U2: stack.Push((int)unchecked((ushort)AsInt64(stack.Pop()))); break;
                    case Code.Conv_U4: stack.Push(unchecked((int)(uint)AsInt64(stack.Pop()))); break;
                    // conv.u8 zero-extends 32-bit values (that is how C# compiles (ulong)uintExpr);
                    // 64-bit values are reinterpreted bit for bit.
                    case Code.Conv_U8: stack.Push(unchecked((long)AsUInt64(stack.Pop()))); break;
                    case Code.Conv_I: stack.Push(unchecked((int)AsInt64(stack.Pop()))); break;
                    case Code.Conv_U: stack.Push(unchecked((int)(uint)AsInt64(stack.Pop()))); break;
                    case Code.Conv_R4: stack.Push((float)AsDouble(stack.Pop())); break;
                    case Code.Conv_R8: stack.Push(AsDouble(stack.Pop())); break;
                    case Code.Conv_R_Un: stack.Push((double)AsUInt64(stack.Pop())); break;
                    case Code.Conv_Ovf_I1: stack.Push((int)checked((sbyte)AsInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_I1_Un: stack.Push((int)checked((sbyte)AsUInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_U1: stack.Push((int)checked((byte)AsInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_U1_Un: stack.Push((int)checked((byte)AsUInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_I2: stack.Push((int)checked((short)AsInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_I2_Un: stack.Push((int)checked((short)AsUInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_U2: stack.Push((int)checked((ushort)AsInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_U2_Un: stack.Push((int)checked((ushort)AsUInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_I4: stack.Push(checked((int)AsInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_I4_Un: stack.Push(checked((int)AsUInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_U4: stack.Push(unchecked((int)checked((uint)AsInt64(stack.Pop())))); break;
                    case Code.Conv_Ovf_U4_Un: stack.Push(unchecked((int)checked((uint)AsUInt64(stack.Pop())))); break;
                    case Code.Conv_Ovf_I8: stack.Push(AsInt64(stack.Pop())); break;
                    case Code.Conv_Ovf_I8_Un: stack.Push(checked((long)AsUInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_U8: stack.Push((long)checked((ulong)AsInt64(stack.Pop()))); break;
                    case Code.Conv_Ovf_U8_Un: stack.Push(unchecked((long)AsUInt64(stack.Pop()))); break;

                    case Code.Box:
                    case Code.Unbox_Any:
                    case Code.Castclass:
                        break; // values are already boxed objects here
                    case Code.Isinst:
                    {
                        var value = stack.Pop();
                        stack.Push(value); // type checks always succeed for the shapes we emulate
                        break;
                    }
                    case Code.Ckfinite:
                        break;

                    case Code.Ldtoken:
                    case Code.Ldftn:
                        stack.Push(new Marker(instruction.Operand?.ToString()));
                        break;

                    case Code.Throw:
                        throw new EmulationException("the emulated code threw an exception");

                    case Code.Constrained:
                        break;

                    default:
                        throw new EmulationException($"unsupported IL opcode {instruction.OpCode.Name} in {method.FullName}");
                }
            }

            return null;

            object Arg(int index) => index < arguments.Length ? arguments[index] : null;
        }

        private static object[] PopArguments(Stack<object> stack, int count)
        {
            var result = new object[count];
            for (var i = count - 1; i >= 0; i--)
                result[i] = stack.Pop();
            return result;
        }

        private object GetField(object target, FieldDef field)
        {
            if (field == null)
                throw new EmulationException("unresolved field");
            if (target is EmulatedObject emulated)
                return emulated.Fields.TryGetValue(field, out var value) ? value : DefaultOf(field.FieldSig?.Type);
            throw new EmulationException($"cannot read field {field.Name} of {target?.GetType().Name ?? "null"}");
        }

        private static void SetField(object target, FieldDef field, object value)
        {
            if (field == null)
                throw new EmulationException("unresolved field");
            if (target is EmulatedObject emulated)
                emulated.Fields[field] = value;
            else
                throw new EmulationException($"cannot write field {field.Name} of {target?.GetType().Name ?? "null"}");
        }

        private static object DefaultOf(TypeSig type) => type?.ElementType switch
        {
            ElementType.Boolean or ElementType.Char or ElementType.I1 or ElementType.U1 or ElementType.I2
                or ElementType.U2 or ElementType.I4 or ElementType.U4 => 0,
            ElementType.I8 or ElementType.U8 => 0L,
            _ => null
        };

        private static object CreateArray(string elementType, int count) => elementType switch
        {
            "System.Byte" => new byte[count],
            "System.SByte" => new sbyte[count],
            "System.Int16" => new short[count],
            "System.UInt16" => new ushort[count],
            "System.Int32" => new int[count],
            "System.UInt32" => new uint[count],
            "System.Int64" => new long[count],
            "System.UInt64" => new ulong[count],
            "System.Char" => new char[count],
            "System.Boolean" => new bool[count],
            "System.Single" => new float[count],
            "System.Double" => new double[count],
            _ => new object[count]
        };

        private object Construct(IMethod ctor, object[] args)
        {
            var declaringType = ctor.DeclaringType?.FullName;
            switch (declaringType)
            {
                case "System.Object":
                    return new object();
                case "System.IO.MemoryStream" when args.Length == 0:
                    return new MemoryStream();
                case "System.IO.MemoryStream" when args.Length == 1 && args[0] is byte[] buffer:
                    return new MemoryStream(buffer);
                case "System.IO.BinaryReader":
                    return new BinaryReader((Stream)args[0]);
                case "System.IO.BinaryWriter":
                    return new BinaryWriter((Stream)args[0]);
                case "System.IO.CryptoStream":
                    return new System.Security.Cryptography.CryptoStream((Stream)args[0],
                        (System.Security.Cryptography.ICryptoTransform)args[1],
                        (System.Security.Cryptography.CryptoStreamMode)args[2]);
                case "System.Security.Cryptography.RSACryptoServiceProvider":
                    return new Marker("rsa");
                case "System.Text.UTF8Encoding":
                    return new UTF8Encoding();
                case "System.Text.UnicodeEncoding":
                    return new UnicodeEncoding();
            }

            var methodDef = ctor.ResolveMethodDef();
            if (methodDef?.DeclaringType != null)
            {
                var instance = new EmulatedObject(methodDef.DeclaringType);
                Interpret(methodDef, instance, args);
                return instance;
            }

            throw new EmulationException($"unsupported constructor {declaringType}::{ctor.Name}");
        }

        private object Invoke(IMethod method, object instance, object[] args)
        {
            var methodDef = method.ResolveMethodDef();
            if (methodDef?.Body != null && methodDef.Module == _module)
                return Interpret(methodDef, instance, args);

            return Intrinsic(method, instance, args);
        }

        /// <summary>Models the BCL (and the handful of runtime helpers) the initialisers call.</summary>
        private object Intrinsic(IMethod method, object instance, object[] args)
        {
            var declaringType = method.DeclaringType?.FullName ?? string.Empty;
            var name = method.Name.String;

            switch (declaringType + "::" + name)
            {
                case "System.Object::.ctor":
                case "System.Object::Finalize":
                    return null;

                case "System.Monitor::Enter":
                case "System.Monitor::Exit":
                case "System.Threading.Monitor::Enter":
                case "System.Threading.Monitor::Exit":
                    return null;

                case "System.IO.BinaryReader::get_BaseStream":
                    return ((BinaryReader)instance).BaseStream;
                case "System.IO.BinaryReader::ReadBytes":
                    return ((BinaryReader)instance).ReadBytes(AsInt32(args[0]));
                case "System.IO.BinaryReader::Read":
                    return ((BinaryReader)instance).Read((byte[])args[0], AsInt32(args[1]), AsInt32(args[2]));
                case "System.IO.BinaryReader::ReadInt32":
                    return ((BinaryReader)instance).ReadInt32();
                case "System.IO.BinaryReader::Close":
                case "System.IO.BinaryReader::Dispose":
                    ((BinaryReader)instance).Close();
                    return null;

                case "System.IO.Stream::set_Position":
                    ((Stream)instance).Position = AsInt64(args[0]);
                    return null;
                case "System.IO.Stream::get_Position":
                    return ((Stream)instance).Position;
                case "System.IO.Stream::get_Length":
                    return ((Stream)instance).Length;
                case "System.IO.Stream::Write":
                    ((Stream)instance).Write((byte[])args[0], AsInt32(args[1]), AsInt32(args[2]));
                    return null;
                case "System.IO.Stream::Close":
                case "System.IO.Stream::Dispose":
                    ((Stream)instance).Close();
                    return null;
                case "System.IO.MemoryStream::ToArray":
                    return ((MemoryStream)instance).ToArray();
                case "System.IO.MemoryStream::get_Length":
                    return ((MemoryStream)instance).Length;

                case "System.Security.Cryptography.CryptoStream::FlushFinalBlock":
                    ((System.Security.Cryptography.CryptoStream)instance).FlushFinalBlock();
                    return null;

                case "System.Security.Cryptography.SymmetricAlgorithm::set_Mode":
                    ((System.Security.Cryptography.SymmetricAlgorithm)instance).Mode =
                        (System.Security.Cryptography.CipherMode)args[0];
                    return null;
                case "System.Security.Cryptography.SymmetricAlgorithm::set_Key":
                    ((System.Security.Cryptography.SymmetricAlgorithm)instance).Key = (byte[])args[0];
                    return null;
                case "System.Security.Cryptography.SymmetricAlgorithm::set_IV":
                    ((System.Security.Cryptography.SymmetricAlgorithm)instance).IV = (byte[])args[0];
                    return null;
                case "System.Security.Cryptography.SymmetricAlgorithm::CreateDecryptor":
                    return ((System.Security.Cryptography.SymmetricAlgorithm)instance)
                        .CreateDecryptor((byte[])args[0], (byte[])args[1]);

                case "System.Array::Reverse":
                    Array.Reverse((Array)args[0]);
                    return null;
                case "System.Array::Copy" when args.Length == 3:
                    Array.Copy((Array)args[0], (Array)args[1], AsInt32(args[2]));
                    return null;
                case "System.Array::Copy":
                    Array.Copy((Array)args[0], AsInt32(args[1]), (Array)args[2], AsInt32(args[3]),
                        AsInt32(args[4]));
                    return null;
                case "System.Array::get_Length":
                    return ((Array)instance).Length;
                case "System.Buffer::BlockCopy":
                    Buffer.BlockCopy((Array)args[0], AsInt32(args[1]), (Array)args[2], AsInt32(args[3]),
                        AsInt32(args[4]));
                    return null;

                case "System.Text.Encoding::get_Unicode":
                    return Encoding.Unicode;
                case "System.Text.Encoding::get_UTF8":
                    return Encoding.UTF8;
                case "System.Text.Encoding::get_ASCII":
                    return Encoding.ASCII;
                case "System.Text.Encoding::GetBytes":
                    return instance is Encoding encoding1
                        ? encoding1.GetBytes((string)args[0])
                        : Encoding.Unicode.GetBytes((string)args[0]);
                case "System.Text.Encoding::GetString":
                {
                    var encoding2 = instance as Encoding ?? Encoding.Unicode;
                    return args.Length == 1
                        ? encoding2.GetString((byte[])args[0])
                        : encoding2.GetString((byte[])args[0], AsInt32(args[1]), AsInt32(args[2]));
                }

                case "System.BitConverter::ToInt32":
                    return BitConverter.ToInt32((byte[])args[0], AsInt32(args[1]));
                case "System.BitConverter::GetBytes":
                    return method.MethodSig.Params[0].ElementType switch
                    {
                        ElementType.I4 or ElementType.U4 => BitConverter.GetBytes(AsInt32(args[0])),
                        ElementType.I8 or ElementType.U8 => BitConverter.GetBytes(AsInt64(args[0])),
                        ElementType.I2 or ElementType.U2 or ElementType.Char =>
                            BitConverter.GetBytes(unchecked((short)AsInt64(args[0]))),
                        _ => throw new EmulationException($"unsupported call {method.FullName}")
                    };
                case "System.Convert::ToBase64String":
                    return Convert.ToBase64String((byte[])args[0]);
                case "System.Convert::FromBase64String":
                    return Convert.FromBase64String((string)args[0]);

                case "System.Reflection.Assembly::GetName":
                    return new Marker("assembly-name");
                case "System.Reflection.Assembly::get_EntryPoint":
                    return null;
                case "System.Reflection.Assembly::GetManifestResourceStream":
                    throw new EmulationException("resource streams must be provided by the caller");
                case "System.Reflection.AssemblyName::GetPublicKeyToken":
                    // NE mixes the token into the key when there is one; null means unsigned.
                    return _module.Assembly?.PublicKeyToken?.Data is { Length: > 0 } token ? token.Clone() : null;
                case "System.Reflection.Assembly::get_Location":
                    // Empty is what an assembly loaded from memory reports. NE then skips the RSA check of its
                    // own file, which has nothing to do with the data being decrypted.
                    return string.Empty;
                case "System.Type::get_Assembly":
                    return new Marker("assembly");
                case "System.Security.Cryptography.RSACryptoServiceProvider::set_UseMachineKeyStore":
                    return null;
                case "System.Reflection.MemberInfo::op_Equality":
                case "System.Reflection.MethodInfo::op_Equality":
                case "System.Reflection.MethodBase::op_Equality":
                case "System.Reflection.Assembly::op_Equality":
                case "System.Reflection.MethodInfo::Equals":
                    return Equals(args[0], args[1]);
                case "System.Reflection.MemberInfo::op_Inequality":
                case "System.Reflection.MethodInfo::op_Inequality":
                case "System.Reflection.MethodBase::op_Inequality":
                case "System.Reflection.Assembly::op_Inequality":
                    return !Equals(args[0], args[1]);
                case "System.Reflection.MethodBase::GetMethodFromHandle":
                    return new Marker("method");

                case "System.String::get_Length":
                    return ((string)instance).Length;
                case "System.String::get_Chars":
                    return (int)((string)instance)[AsInt32(args[0])];
                case "System.String::Substring":
                    return args.Length == 1
                        ? ((string)instance).Substring(AsInt32(args[0]))
                        : ((string)instance).Substring(AsInt32(args[0]), AsInt32(args[1]));
                case "System.String::Concat":
                    return string.Concat(args.Select(x => x?.ToString()));
                case "System.String::op_Equality":
                    return Equals(args[0], args[1]);
                case "System.String::op_Inequality":
                    return !Equals(args[0], args[1]);

                case "System.Type::GetTypeFromHandle":
                    return new Marker("type");
                case "System.Exception::.ctor":
                    return new Marker("exception");
            }

            throw new EmulationException($"unsupported call {declaringType}::{name}");
        }

        private static void Arithmetic(Stack<object> stack, Func<long, long, long> operation, bool overflow = false)
        {
            var right = stack.Pop();
            var left = stack.Pop();
            if (left is double or float || right is double or float)
                throw new EmulationException("floating point arithmetic is not supported");

            // IL integer arithmetic is 32-bit unless an operand is 64-bit; the truncation below is what
            // makes wrapping (for example the uint multiplies in NE's key stream) behave like the real code.
            var wide = left is long or ulong || right is long or ulong;
            var result = operation(AsInt64(left), AsInt64(right));
            if (wide)
                stack.Push(result);
            else
                stack.Push(overflow ? checked((int)result) : unchecked((int)result));
        }

        /// <summary>The value alone decides the width of a shift; its count is always an int32.</summary>
        private static void Shift(Stack<object> stack, Func<int, int, int> narrow, Func<long, int, long> wide)
        {
            var count = AsInt32(stack.Pop());
            var value = stack.Pop();
            stack.Push(value is long or ulong ? wide(AsInt64(value), count) : (object)narrow(AsInt32(value), count));
        }

        /// <summary>Pops index and array, returns the element as a long (or the raw object).</summary>
        private static long Element(Stack<object> stack, bool numeric)
        {
            var index = AsInt32(stack.Pop());
            var array = (Array)stack.Pop();
            var value = array.GetValue(index);
            return numeric ? AsInt64(value) : 0;
        }

        private static object Element(Stack<object> stack)
        {
            var index = AsInt32(stack.Pop());
            var array = (Array)stack.Pop();
            // The evaluation stack knows no small integers: everything below 64 bits is an int32 there.
            return array.GetValue(index) switch
            {
                byte or sbyte or short or ushort or char or bool or uint => AsInt32(array.GetValue(index)),
                ulong wide => unchecked((long)wide),
                var element => element
            };
        }

        /// <summary>Pops two operands (right on top) and returns the IL comparison result.</summary>
        private static int CompareOperands(Stack<object> stack)
        {
            var right = stack.Pop();
            var left = stack.Pop();
            return Compare(left, right);
        }

        /// <summary>Same as <see cref="CompareOperands" /> for the .un opcodes; "x > null" is IL's "x != null".</summary>
        private static int CompareUnsigned(Stack<object> stack)
        {
            var right = stack.Pop();
            var left = stack.Pop();
            if (left is null or not ValueType || right is null or not ValueType)
                return Equals(left, right) ? 0 : left == null ? -1 : 1;
            if (left is double or float || right is double or float)
                return AsDouble(left).CompareTo(AsDouble(right));
            return AsUInt64(left).CompareTo(AsUInt64(right));
        }

        private static bool IsTrue(object value) => value switch
        {
            null => false,
            bool b => b,
            int i => i != 0,
            long l => l != 0,
            _ => true
        };

        private static int Compare(object left, object right)
        {
            if (left is string leftString || right is string)
                return string.CompareOrdinal(left as string, right as string);
            if (left is double or float || right is double or float)
                return AsDouble(left).CompareTo(AsDouble(right));
            if (left is not (null or ValueType) || right is not (null or ValueType))
                return ReferenceEquals(left, right) ? 0 : 1;
            return AsInt64(left).CompareTo(AsInt64(right));
        }

        private static object ConvertTo(Type type, object value)
        {
            if (value == null || type == null || type.IsInstanceOfType(value))
                return value;
            if (type == typeof(byte)) return unchecked((byte)AsInt64(value));
            if (type == typeof(sbyte)) return unchecked((sbyte)AsInt64(value));
            if (type == typeof(short)) return unchecked((short)AsInt64(value));
            if (type == typeof(ushort)) return unchecked((ushort)AsInt64(value));
            if (type == typeof(int)) return unchecked((int)AsInt64(value));
            if (type == typeof(uint)) return unchecked((uint)AsInt64(value));
            if (type == typeof(long)) return AsInt64(value);
            if (type == typeof(ulong)) return unchecked((ulong)AsInt64(value));
            if (type == typeof(char)) return (char)AsInt64(value);
            if (type == typeof(bool)) return AsInt64(value) != 0;
            if (type == typeof(float)) return (float)AsDouble(value);
            if (type == typeof(double)) return AsDouble(value);
            return value;
        }

        private static long AsInt64(object value) => value switch
        {
            null => 0,
            int i => i,
            long l => l,
            uint u => u,
            ulong ul => unchecked((long)ul),
            short s => s,
            ushort us => us,
            byte b => b,
            sbyte sb => sb,
            char c => c,
            bool bo => bo ? 1 : 0,
            float f => (long)f,
            double d => (long)d,
            _ => Convert.ToInt64(value)
        };

        private static int AsInt32(object value) => unchecked((int)AsInt64(value));

        /// <summary>
        ///     Unsigned interpretation of an operand: 32-bit values are zero extended, 64-bit values are
        ///     reinterpreted. This is what the <c>.un</c> opcodes and <c>conv.r.un</c> require.
        /// </summary>
        private static ulong AsUInt64(object value) => value switch
        {
            long l => unchecked((ulong)l),
            ulong ul => ul,
            _ => unchecked((uint)AsInt64(value))
        };

        private static double AsDouble(object value) => value switch
        {
            null => 0,
            double d => d,
            float f => f,
            _ => AsInt64(value)
        };

        /// <summary>Opaque value used where a real runtime object is not needed.</summary>
        internal sealed class Marker
        {
            public Marker(string name) => Name = name;

            public string Name { get; }

            public override string ToString() => $"<{Name}>";
        }
    }
}
