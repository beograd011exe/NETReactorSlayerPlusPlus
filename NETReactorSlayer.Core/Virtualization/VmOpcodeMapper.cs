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

namespace NETReactorSlayer.Core.Virtualization
{
    /// <summary>
    ///     Recovers the meaning of VM opcodes in builds that shuffle the opcode numbers. Every handler of the
    ///     interpreter's big switch is classified by what its IL does; nothing depends on names or numbers.
    ///     A handler that is not recognised stays out of the map, so translating a method that uses it fails
    ///     instead of producing wrong IL.
    /// </summary>
    internal sealed class VmOpcodeMapper
    {
        // The interpreter switch has 176 cases; the VM's own helper switches have fewer than 20.
        private const int MinHandlers = 100;

        // Handlers of an interpreter that is still encrypted all look alike; a readable one has 70+ meanings.
        private const int MinSemantics = 30;

        private readonly MethodDef _interpreter;
        private readonly Dictionary<Instruction, int> _index = new();
        private TypeDef _intValue;
        private IField _arguments, _locals;

        private VmOpcodeMapper(MethodDef interpreter)
        {
            _interpreter = interpreter;
            var instructions = interpreter.Body.Instructions;
            for (var i = 0; i < instructions.Count; i++)
                _index[instructions[i]] = i;
        }

        /// <summary>Returns the opcode map of the module's VM interpreter, or null when there is none.</summary>
        public static Dictionary<byte, VmSemantic> Build(ModuleDef module)
        {
            // The application can have big switches of its own. Nearly every handler of a real interpreter is
            // recognised and next to nothing of anything else, so the best candidate is the interpreter.
            Dictionary<byte, VmSemantic> best = null;
            foreach (var method in module.GetTypes().SelectMany(x => x.Methods))
            {
                if (!method.HasBody || method.IsStatic || method.DeclaringType.DeclaringType == null)
                    continue;
                if (method.Body.Instructions.FirstOrDefault(x => x.OpCode.Code == Code.Switch &&
                                                                 x.Operand is IList<Instruction> targets &&
                                                                 targets.Count >= MinHandlers) is { } dispatch)
                {
                    var map = new VmOpcodeMapper(method).Map((IList<Instruction>)dispatch.Operand);
                    if (map.Count > (best?.Count ?? 0) &&
                        map.Values.Select(x => x.ToString()).Distinct().Count() >= MinSemantics)
                        best = map;
                }
            }

            return best;
        }

        private Dictionary<byte, VmSemantic> Map(IList<Instruction> targets)
        {
            // The Int32 wrapper is the value class whose overrides contain the plain IL operators.
            _intValue = _interpreter.DeclaringType.DeclaringType.NestedTypes
                .Where(type => type.FindConstructors().Any(x => x.MethodSig.Params.Count == 1 &&
                                                                x.MethodSig.Params[0].ElementType == ElementType.I4))
                .OrderByDescending(type => type.Methods.Count(x => x.IsVirtual))
                .FirstOrDefault();

            var handlers = targets.Take(256).Select(x => new Handler(Reachable(x), _interpreter.DeclaringType.DeclaringType)).ToList();

            // The argument and local arrays are told apart by the handlers that write to them.
            foreach (var handler in handlers.Where(x => x.IsSlotStore))
            {
                var array = handler.SlotArray();
                if (array == null)
                    continue;
                if (handler.Calls("System.Reflection.MethodBase::get_IsStatic"))
                    _arguments ??= array;
                else if (handler.Calls("::get_Item"))
                    _locals ??= array;
            }

            var map = new Dictionary<byte, VmSemantic>();
            for (var i = 0; i < handlers.Count; i++)
                if (Classify(handlers[i]) is { } semantic)
                    map[(byte)i] = semantic;
            return map;
        }

        private VmSemantic Classify(Handler h)
        {
            if (h.Code.Count == 1 && h.Has(Code.Ret))
                return new VmSemantic(16); // nop

            if (h.Has(Code.Castclass) && h.Types.Contains("System.Int32[]"))
                return new VmSemantic(13); // switch
            if (h.IsJump)
                return ClassifyJump(h);
            if (h.Code.Any(x => x.IsLdcI4() && x.GetLdcI4Value() == -3)) // pc = -3 leaves the interpreter loop
                return new VmSemantic(41); // ret

            // Address-of wrappers: the handler pops the instance (nothing for a static field) and pushes an
            // object that reads and writes the location later. Field wrappers go through
            // FieldInfo.GetValue/SetValue; slot wrappers store into the interpreter's local or argument array.
            if (h.UsesOperand && h.Pushes == 1 && h.CreatedType is { } location)
            {
                if (IsFieldReference(location))
                    return h.Pops == 1 ? new VmSemantic(26) : h.Pops == 0 ? new VmSemantic(80) : null; // ldflda, ldsflda
                if (h.Pops == 0 && SlotArray(location) is { } slots)
                    return SameField(slots, _locals) ? new VmSemantic(152) // ldloca
                        : SameField(slots, _arguments) ? new VmSemantic(123) // ldarga
                        : null;
            }

            if (h.Pops == 0)
                return ClassifyWithoutPops(h);

            if (h.Has(Code.Throw) && h.Types.Contains("System.Exception"))
                return new VmSemantic(165); // throw
            if (h.Pops == 1 && h.Has(Code.Pop) && h.Pushes == 0 && h.Code.Count <= 6)
                return new VmSemantic(89); // pop
            if (h.Calls("System.Reflection.FieldInfo::SetValue"))
                return h.Pops == 1 ? new VmSemantic(153) : new VmSemantic(129); // stsfld, stfld
            if (h.Calls("System.Reflection.FieldInfo::GetValue"))
                return new VmSemantic(42); // ldfld
            if (h.Calls("System.Reflection.MethodBase::GetParameters"))
                return h.Types.Contains("System.Reflection.ConstructorInfo") ? new VmSemantic(88) : null; // newobj
            if (h.Calls("System.Array::CreateInstance"))
                return new VmSemantic(98); // newarr
            if (h.Calls("System.Array::SetValue"))
                return h.UsesOperand ? new VmSemantic(83) : new VmSemantic(146); // stelem
            if (h.Calls("System.Array::GetValue"))
                return ClassifyLdelem(h);
            if (h.Calls("System.Array::get_Length"))
                return new VmSemantic(46); // ldlen
            if (h.IsSlotStore)
                return SameField(h.SlotArray(), _arguments) ? new VmSemantic(132) // starg
                    : SameField(h.SlotArray(), _locals) ? new VmSemantic(10) // stloc
                    : null;

            // Store through a managed pointer: pop the value, pop the reference, and let the reference
            // object store it (a single virtual one-parameter void method on the value base class).
            if (h.Pops == 2 && h.Pushes == 0 && !h.UsesOperand && !h.CallsFramework &&
                h.Virtuals.Count == 1 && h.Virtuals[0].MethodSig.Params.Count == 1 &&
                h.Virtuals[0].MethodSig.RetType.ElementType == ElementType.Void)
                return new VmSemantic(49); // stind

            // box T: pop a value and push a reference wrapper holding it as T. A null value becomes the
            // default instance of T; unlike ldobj (which branches on IsValueType) the path is unconditional.
            if (h.Pops == 1 && h.Pushes == 1 && h.UsesOperand && h.CreatedType is { } boxed &&
                h.Calls("System.Activator::CreateInstance") && !h.Calls("System.Type::get_IsValueType") &&
                !IsFieldReference(boxed) && SlotArray(boxed) == null)
                return new VmSemantic(OpCodes.Box);

            if (h.UsesOperand || h.CallsFramework)
                return null;

            // What is left are operators: they pop values, call one virtual on the value class and push.
            var operators = h.Virtuals.Select(Override).Where(x => x != null).Distinct().ToList();
            if (operators.Count != 1)
                return null;
            var signature = operators[0].MethodSig;
            if (h.Pops == 2 && signature.Params.Count == 1)
                return signature.RetType.ElementType == ElementType.Boolean
                    ? Direct(Comparison(operators[0]) switch
                    {
                        Code.Beq => OpCodes.Ceq,
                        Code.Blt => OpCodes.Clt,
                        Code.Blt_Un => OpCodes.Clt_Un,
                        Code.Bgt => OpCodes.Cgt,
                        Code.Bgt_Un => OpCodes.Cgt_Un,
                        _ => null
                    })
                    : Direct(Binary(operators[0]));
            return h.Pops == 1 && signature.Params.Count == 0 && h.Pushes == 1
                ? Direct(Unary(operators[0]))
                : null;
        }

        private VmSemantic ClassifyJump(Handler h)
        {
            if (h.Pops == 0)
                return new VmSemantic(h.StoresFlag ? (byte)158 : (byte)100); // leave, br

            var operators = h.Virtuals.Select(Override)
                .Where(x => x?.MethodSig.RetType.ElementType == ElementType.Boolean).Distinct().ToList();
            if (h.Pops == 1 && operators.Count == 1 && operators[0].MethodSig.Params.Count == 0)
                return new VmSemantic(h.Has(Code.Ceq) ? (byte)40 : (byte)142); // brfalse, brtrue
            if (h.Pops != 2)
                return null;

            // bgt.un has a second, reference-comparing path (IL uses it for "x != null"); the ordered
            // comparison identifies the opcode, the equality is only its fallback.
            var comparisons = operators.Where(x => x.MethodSig.Params.Count == 1).Select(Comparison).Distinct()
                .ToList();
            if (comparisons.Count == 2)
                comparisons.Remove(Code.Bne_Un);
            return comparisons.Count == 1 && comparisons[0] is { } code ? Direct(code.ToOpCode()) : null;
        }

        private VmSemantic ClassifyWithoutPops(Handler h)
        {
            if (h.Calls("System.Reflection.Module::ResolveString"))
                return new VmSemantic(128); // ldstr
            if (h.Calls("System.Reflection.FieldInfo::GetValue"))
                return new VmSemantic(126); // ldsfld
            if (h.Has(Code.Throw) || h.Has(Code.Rethrow))
                return null;
            if (h.CallFlag is { } isDirect) // the flag skips the search for an override
                return new VmSemantic(isDirect ? (byte)117 : (byte)90); // call, callvirt
            if (h.Peeks)
                return new VmSemantic(7); // dup
            if (h.Has(Code.Ldelem_Ref) && h.Pushes == 1)
                return SameField(h.SlotArray(), _arguments) ? new VmSemantic(11) // ldarg
                    : SameField(h.SlotArray(), _locals) ? new VmSemantic(37) // ldloc
                    : null;
            if (h.Pushes > 0)
            {
                if (h.Code.Any(x => x.Operand is IMethod))
                {
                    var created = h.Created.Distinct().ToList();
                    if (created.Count == 1 && h.Created.Count == 1 && h.Code.Count <= 9)
                    {
                        if (created[0] == "System.Object" && h.Has(Code.Ldnull))
                            return new VmSemantic(62); // ldnull
                        if (created[0] == "System.Int32" && h.UsesOperand)
                            return new VmSemantic(166); // ldc.i4
                        if (created[0] == "System.Int64" && h.Types.Contains("System.Int64"))
                            return new VmSemantic(63); // ldc.i8
                        if (created[0] == "System.Single" && h.Types.Contains("System.Single"))
                            return new VmSemantic(78); // ldc.r4
                        if (created[0] == "System.Double" && h.Types.Contains("System.Double"))
                            return new VmSemantic(71); // ldc.r8
                    }
                }

                var ldtoken = ClassifyLdtoken(h);
                if (ldtoken != null)
                    return ldtoken;

                return null;
            }

            return h.Code.Count == 4 && h.StoresFlag ? new VmSemantic(160) : null; // endfinally
        }

        // ldtoken: either the interpreter calls a wrapper of its own that returns the resolved MemberInfo,
        // or (newer builds) it resolves the token itself. The try path only ever calls Module.ResolveType;
        // the fallback resolvers (Method/Field/Member) live in catch blocks that the reachable scan does
        // not visit. The resolved member is boxed into a VM object wrapper (ctor(System.Object)), which a
        // sizeof-shaped handler (a single ResolveType, pushing the size via the Int32 value class) does
        // not build.
        private VmSemantic ClassifyLdtoken(Handler h)
        {
            var resolvers = new[] { "ResolveType", "ResolveMethod", "ResolveField", "ResolveMember" }
                .Count(name => h.Calls("System.Reflection.Module::" + name));
            if (h.CallsOwnReturning("System.Reflection.MemberInfo") || resolvers >= 2 ||
                (h.Calls("System.Reflection.Module::ResolveType") && h.Created.Contains("System.Object") &&
                 !h.Has(Code.Sizeof) && !h.Calls("System.Runtime.InteropServices.Marshal::SizeOf")))
                return new VmSemantic(60); // ldtoken
            return null;
        }

        private static VmSemantic ClassifyLdelem(Handler h)
        {
            if (h.UsesOperand)
                return null;
            var tokens = h.Code.Where(x => x.OpCode.Code == Code.Ldtoken)
                .Select(x => (x.Operand as ITypeDefOrRef)?.FullName).Distinct().ToList();
            if (tokens.Count == 0)
                return h.Calls("System.Type::GetElementType") ? new VmSemantic(134) : null; // ldelem.ref
            if (tokens.Count != 1)
                return null;
            return tokens[0] switch
            {
                "System.Byte" => new VmSemantic(61),
                "System.Int32" => new VmSemantic(66),
                "System.IntPtr" => new VmSemantic(58),
                "System.Int64" => new VmSemantic(59),
                "System.Single" => new VmSemantic(92),
                "System.Int16" => new VmSemantic(95),
                "System.UInt32" => new VmSemantic(114),
                "System.Double" => new VmSemantic(133),
                "System.SByte" => new VmSemantic(137),
                "System.UInt16" => new VmSemantic(143),
                _ => null
            };
        }

        private static OpCode Binary(MethodDef method)
        {
            var operators = method.Body.Instructions.Select(x => x.OpCode.Code).Where(x => x is
                Code.Add or Code.Add_Ovf or Code.Add_Ovf_Un or Code.Sub or Code.Sub_Ovf or Code.Sub_Ovf_Un or
                Code.Mul or Code.Mul_Ovf or Code.Mul_Ovf_Un or Code.Div or Code.Div_Un or Code.Rem or Code.Rem_Un or
                Code.And or Code.Or or Code.Xor or Code.Shl or Code.Shr or Code.Shr_Un).Distinct().ToList();
            // Shifts mask their count with "& 31".
            if (operators.Count == 2)
                operators.Remove(Code.And);
            return operators.Count == 1 ? operators[0].ToOpCode() : null;
        }

        private static Code? Comparison(MethodDef method)
        {
            var codes = method.Body.Instructions.Select(x => x.OpCode.Code)
                .Where(x => x is Code.Ceq or Code.Clt or Code.Clt_Un or Code.Cgt or Code.Cgt_Un).ToList();
            var ordered = codes.Where(x => x != Code.Ceq).Distinct().ToList();
            var equals = codes.Count(x => x == Code.Ceq);
            if (ordered.Count == 0)
                return equals switch { 1 => Code.Beq, 2 => Code.Bne_Un, _ => null };
            if (ordered.Count != 1)
                return null;
            return (ordered[0], equals > 0) switch
            {
                (Code.Clt, false) => Code.Blt,
                (Code.Clt_Un, false) => Code.Blt_Un,
                (Code.Cgt, false) => Code.Bgt,
                (Code.Cgt_Un, false) => Code.Bgt_Un,
                (Code.Clt, true) => Code.Bge,
                (Code.Clt_Un, true) => Code.Bge_Un,
                (Code.Cgt, true) => Code.Ble,
                (Code.Cgt_Un, true) => Code.Ble_Un,
                _ => null
            };
        }

        private OpCode Unary(MethodDef method)
        {
            var body = method.Body.Instructions.Where(x => x.OpCode.Code != Code.Nop).ToList();
            if (body.Any(x => x.OpCode.Code == Code.Neg))
                return OpCodes.Neg;
            if (body.Any(x => x.OpCode.Code == Code.Not))
                return OpCodes.Not;

            // conv.X delegates to a "ToX" helper, conv.ovf.X does the work itself. That is the only
            // difference between the two for the conversions that cannot overflow.
            var plain = false;
            if (body.Count == 3 && body[1].Operand is IMethod helper && Override(helper.ResolveMethodDef()) is { } target)
            {
                plain = true;
                body = target.Body.Instructions.Where(x => x.OpCode.Code != Code.Nop).ToList();
            }

            if (body.Any(x => x.OpCode.FlowControl == FlowControl.Cond_Branch))
                return null; // native int conversions branch on IntPtr.Size
            var conversions = body.Select(x => x.OpCode).Where(x => x.Name.StartsWith("conv.")).ToList();
            var source = body.Select(x => x.Operand).OfType<IField>().LastOrDefault()?.FieldSig?.Type.ElementType;
            var kind = body.Where(x => x.IsLdcI4()).Select(x => (int?)x.GetLdcI4Value()).LastOrDefault();
            switch (conversions.Count)
            {
                case 0:
                    return (source, plain) switch
                    {
                        (ElementType.I1, true) => OpCodes.Conv_I1,
                        (ElementType.U1, true) => OpCodes.Conv_U1,
                        (ElementType.I2, true) => OpCodes.Conv_I2,
                        (ElementType.U2, true) => OpCodes.Conv_U2,
                        (ElementType.I4, true) => OpCodes.Conv_I4,
                        (ElementType.U4, true) => OpCodes.Conv_U4,
                        (ElementType.I4, false) => OpCodes.Conv_Ovf_I4,
                        (ElementType.U4, false) => OpCodes.Conv_Ovf_U4_Un,
                        _ => null
                    };
                case 1:
                    return (conversions[0].Code, plain) switch
                    {
                        (Code.Conv_I8, true) => OpCodes.Conv_I8,
                        (Code.Conv_U8, true) => OpCodes.Conv_U8,
                        (Code.Conv_I8, false) => OpCodes.Conv_Ovf_I8,
                        (Code.Conv_U8, false) => kind == 7 ? OpCodes.Conv_Ovf_I8_Un : OpCodes.Conv_Ovf_U8_Un,
                        _ => conversions[0]
                    };
                case 2 when conversions[0].Code == Code.Conv_R_Un:
                    return OpCodes.Conv_R_Un;
                default:
                    return null;
            }
        }

        private static VmSemantic Direct(OpCode opCode) => opCode == null ? null : new VmSemantic(opCode);

        private static bool SameField(IField a, IField b) =>
            a != null && b != null && a.ResolveFieldDef() == b.ResolveFieldDef();

        private static bool Calls(MethodDef method, string declaringType, string name) =>
            method.HasBody && method.Body.Instructions.Any(x => x.Operand is IMethod called &&
                                                               called.Name == name &&
                                                               called.DeclaringType?.FullName == declaringType);

        /// <summary>A wrapper around a field: it loads through FieldInfo.GetValue and stores through SetValue.</summary>
        private static bool IsFieldReference(TypeDef type) =>
            type.Methods.Any(x => Calls(x, "System.Reflection.FieldInfo", "GetValue")) &&
            type.Methods.Any(x => Calls(x, "System.Reflection.FieldInfo", "SetValue"));

        /// <summary>
        ///     The array a slot reference writes to: the store method does <c>array[index] = value</c> with
        ///     <c>stelem.ref</c>, where the array field belongs to the interpreter, not to the wrapper. Some builds
        ///     declare that field as object, others as an array.
        /// </summary>
        private static IField SlotArray(TypeDef type)
        {
            foreach (var method in type.Methods)
            {
                if (!method.HasBody)
                    continue;
                var code = method.Body.Instructions;
                for (var i = 0; i < code.Count; i++)
                {
                    if (code[i].OpCode.Code != Code.Stelem_Ref)
                        continue;
                    for (var k = i - 1; k >= 0; k--)
                        if (code[k].OpCode.Code == Code.Ldfld && code[k].Operand is IField field &&
                            field.ResolveFieldDef()?.DeclaringType != type &&
                            field.FieldSig?.Type.ElementType is ElementType.Object or ElementType.SZArray)
                            return field;
                }
            }

            return null;
        }

        /// <summary>The Int32 wrapper's implementation of a virtual declared on the value base class.</summary>
        private MethodDef Override(MethodDef method) =>
            method == null || !method.IsVirtual
                ? null
                : _intValue?.Methods.FirstOrDefault(x => x.IsVirtual && x.HasBody && x.Name == method.Name &&
                                                         new SigComparer().Equals(x.MethodSig, method.MethodSig));

        private List<Instruction> Reachable(Instruction start)
        {
            var instructions = _interpreter.Body.Instructions;
            var seen = new SortedSet<int>();
            var queue = new Queue<int>();
            queue.Enqueue(_index[start]);
            while (queue.Count > 0)
            {
                var i = queue.Dequeue();
                if (i >= instructions.Count || !seen.Add(i))
                    continue;
                var instruction = instructions[i];
                if (instruction.Operand is Instruction target)
                    queue.Enqueue(_index[target]);
                else if (instruction.Operand is IList<Instruction> targets)
                    foreach (var item in targets)
                        queue.Enqueue(_index[item]);
                if (instruction.OpCode.FlowControl is not (FlowControl.Branch or FlowControl.Return or FlowControl.Throw))
                    queue.Enqueue(i + 1);
            }

            return seen.Select(x => instructions[x]).Where(x => x.OpCode.Code != Code.Nop).ToList();
        }

        /// <summary>
        ///     The array of a slot access: the first "this.array" followed by its index, which is either a local or
        ///     "(int)this.operand". Some builds declare the field as object, so its type says nothing.
        /// </summary>
        internal static IField IndexedField(IList<Instruction> code)
        {
            for (var i = 0; i + 1 < code.Count; i++)
                if (code[i].OpCode.Code == Code.Ldfld &&
                    (code[i + 1].IsLdloc() || i + 3 < code.Count && code[i + 1].IsLdarg() &&
                        code[i + 2].OpCode.Code == Code.Ldfld && code[i + 3].OpCode.Code == Code.Unbox_Any))
                    return code[i].Operand as IField;
            return null;
        }

        /// <summary>One interpreter case, reduced to the facts the classifier looks at.</summary>
        private sealed class Handler
        {
            public Handler(List<Instruction> code, TypeDef outer)
            {
                Code = code;
                for (var i = 0; i < code.Count; i++)
                {
                    var instruction = code[i];
                    if (instruction.Operand is ITypeDefOrRef type)
                        Types.Add(type.FullName);
                    if (instruction.OpCode.Code == dnlib.DotNet.Emit.Code.Unbox_Any && i > 0 &&
                        code[i - 1].Operand is IField { FieldSig: { Type: { ElementType: ElementType.Object } } })
                        UsesOperand = true;
                    // pc = (int)operand - 1
                    if (instruction.OpCode.Code == dnlib.DotNet.Emit.Code.Stfld && i > 1 &&
                        code[i - 1].OpCode.Code == dnlib.DotNet.Emit.Code.Sub && code[i - 2].IsLdcI4())
                        IsJump = true;
                    if (instruction.OpCode.Code == dnlib.DotNet.Emit.Code.Stfld &&
                        instruction.Operand is IField { FieldSig: { Type: { ElementType: ElementType.Boolean } } })
                        StoresFlag = true;
                    if (instruction.Operand is not IMethod called)
                        continue;

                    Called.Add($"{called.DeclaringType?.FullName}::{called.Name}");
                    var definition = called.DeclaringType is TypeSpec ? null : called.ResolveMethodDef();
                    if (definition == null || !definition.HasBody && !definition.IsAbstract)
                    {
                        CallsFramework = true;
                        continue;
                    }

                    Own.Add(definition);
                    var parameters = definition.MethodSig.Params;
                    if (definition.IsConstructor)
                    {
                        if (parameters.Count == 1)
                            Created.Add(parameters[0].FullName);
                        if (definition.DeclaringType?.DeclaringType == outer)
                            CreatedTypes.Add(definition.DeclaringType);
                        continue;
                    }

                    if (definition.IsVirtual)
                        Virtuals.Add(definition);
                    if (parameters.Count == 1 && parameters[0].ElementType == ElementType.Boolean && i > 0 &&
                        code[i - 1].IsLdcI4() && code.Count <= 5)
                        CallFlag = code[i - 1].GetLdcI4Value() != 0;
                    if (definition.IsStatic || !definition.HasBody)
                        continue;
                    // The evaluation stack is a List<Value>: pop removes, push adds, peek only reads.
                    var names = definition.Body.Instructions.Select(x => x.Operand).OfType<IMethod>()
                        .Select(x => x.Name.String).ToList();
                    if (parameters.Count == 0 && names.Contains("RemoveAt"))
                        Pops++;
                    else if (parameters.Count == 0 && names.Contains("get_Item") && names.Contains("get_Count"))
                        Peeks = true;
                    else if (parameters.Count == 1 && names.Contains("Add") && names.Count == 1)
                        Pushes++;
                }
            }

            public List<Instruction> Code { get; }
            public HashSet<string> Types { get; } = new();
            public List<MethodDef> Virtuals { get; } = new();
            public List<string> Created { get; } = new();

            /// <summary>Wrapper types of the interpreter's outer class that the handler constructs.</summary>
            public List<TypeDef> CreatedTypes { get; } = new();

            public TypeDef CreatedType => CreatedTypes.Count == 1 ? CreatedTypes[0] : null;
            public int Pops { get; }
            public int Pushes { get; }
            public bool Peeks { get; }
            public bool IsJump { get; }
            public bool StoresFlag { get; }
            public bool UsesOperand { get; }
            public bool? CallFlag { get; }
            public bool CallsFramework { get; }

            /// <summary>stloc or starg: "slots[operand] = pop" (starg pops in both of its branches).</summary>
            public bool IsSlotStore => UsesOperand && Pops is 1 or 2 && Has(dnlib.DotNet.Emit.Code.Stelem_Ref) &&
                                       (Pops == 1 || Calls("System.Reflection.MethodBase::get_IsStatic")) &&
                                       !Calls("::GetParameters");
            private List<string> Called { get; } = new();
            private List<MethodDef> Own { get; } = new();

            public bool Has(Code code) => Code.Any(x => x.OpCode.Code == code);

            public bool Calls(string suffix) => Called.Any(x => x.EndsWith(suffix, System.StringComparison.Ordinal));

            public bool CallsOwnReturning(string type) => Own.Any(x => x.MethodSig.RetType.FullName == type);

            public IField SlotArray() => IndexedField(Code);
        }
    }

    /// <summary>
    ///     What a VM opcode does: either one of the translator's canonical opcode numbers, or a plain CIL
    ///     operator that can be emitted as is.
    /// </summary>
    internal sealed class VmSemantic
    {
        public VmSemantic(byte canonical) => Canonical = canonical;

        public VmSemantic(OpCode direct) => Direct = direct;

        public byte Canonical { get; }
        public OpCode Direct { get; }

        public override string ToString() => Direct?.Name ?? VmOps.Name(Canonical);
    }
}
