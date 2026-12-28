using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Writer;

namespace NETReactorSlayer.Core.Virtualization.RegVm
{
    /// <summary>
    ///     Translates a decoded NET Reactor 7.7.2 register-VM program back into a dnlib <see cref="CilBody" />.
    ///     Registers become a <c>long[]</c> local, object slots an <c>object[]</c> local, VM branches become
    ///     real IL branches. Handlers are dispatched by semantic role (their numbers are permuted per build).
    ///     Call sites (Class16/Class17) call the wrapper method the VM delegates to; runtime callbacks
    ///     (Class27/Class41) and the array helpers are resolved by name / signature in the module.
    /// </summary>
    internal static class RegVmTranslator
    {
        public static CilBody Translate(MethodDef stub, RegVmProgram program, RegVmDecoded dec,
            RegVmRole[] roles, ModuleDef module)
        {
            if (program.ArgKinds == null)
                throw new InvalidOperationException("VM program has no argument descriptors.");
            var argCount = program.ArgKinds.Length;
            // Parameters includes the hidden 'this', which the VM receives like any other argument.
            var formalCount = stub.MethodSig == null ? -1 : stub.Parameters.Count;
            if (stub.MethodSig == null || formalCount > argCount ||
                (formalCount < argCount && stub.GenericParameters.Count == 0))
                throw new InvalidOperationException(
                    $"stub has {formalCount} parameter(s), VM program expects {argCount}.");

            var r = new Local(new SZArraySig(module.CorLibTypes.Int64));
            var obj = new Local(new SZArraySig(module.CorLibTypes.Object));
            var body = new CilBody { InitLocals = true, MaxStack = 32 };
            body.Variables.Add(r);
            body.Variables.Add(obj);
            var c = body.Instructions;

            EmitInt(c, program.RegCount);
            c.Add(Instruction.Create(OpCodes.Newarr, module.CorLibTypes.Int64.TypeDefOrRef));
            c.Add(Instruction.Create(OpCodes.Stloc, r));
            EmitInt(c, program.ObjCount);
            c.Add(Instruction.Create(OpCodes.Newarr, module.CorLibTypes.Object.TypeDefOrRef));
            c.Add(Instruction.Create(OpCodes.Stloc, obj));

            // prologue: parameters -> VM registers / object slots
            Local genericDefault = null;
            TypeSpecUser genericTypeSpec = null;
            if (stub.GenericParameters.Count > 0 && argCount > stub.Parameters.Count)
            {
                var gsig = new GenericMVar(0);
                genericTypeSpec = new TypeSpecUser(gsig);
                genericDefault = new Local(gsig);
                body.Variables.Add(genericDefault);
            }
            int longIdx = 0, objIdx = 0;
            for (var i = 0; i < argCount; i++)
            {
                var kind = program.ArgKinds[i];
                // 1 int, 4 long, 5 ulong, 6 sbyte, 7 byte, 8 short, 9 ushort, 10 uint, 11 bool, 12 char, 13 nint,
                // 14 nuint, 15 float, 16 double. uint is sign extended (the VM does "(int)Convert.ToUInt32(x)")
                // and both floating point types are kept as the bits of a double.
                if (kind is 1 or >= 4 and <= 16)
                {
                    var reg = program.LongArgRegs[longIdx++];
                    BeginStoreReg(c, r, reg);
                    c.Add(Instruction.Create(OpCodes.Ldarg, stub.Parameters[i]));
                    if (kind is 15 or 16)
                        c.Add(Instruction.Create(OpCodes.Call, BitConverterMethod(module, "DoubleToInt64Bits",
                            module.CorLibTypes.Int64, module.CorLibTypes.Double)));
                    else if (stub.Parameters[i].Type.ElementType is not (ElementType.I8 or ElementType.U8))
                        c.Add(Instruction.Create(kind == 14 ? OpCodes.Conv_U8 : OpCodes.Conv_I8));
                    c.Add(Instruction.Create(OpCodes.Stelem_I8));
                }
                else if (kind == 2)
                {
                    var slot = program.ObjArgSlots[objIdx++];
                    c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                    EmitInt(c, slot);
                    if (i < stub.Parameters.Count)
                    {
                        var type = stub.Parameters[i].Type;
                        if (type.IsByRef)
                            throw new InvalidOperationException($"argument {i} is a reference in an object slot.");
                        c.Add(Instruction.Create(OpCodes.Ldarg, stub.Parameters[i]));
                        EmitBox(c, type);
                    }
                    else if (i == stub.Parameters.Count && genericDefault != null)
                    {
                        // generic VM stub passes default(T) as the first hidden argument
                        c.Add(Instruction.Create(OpCodes.Ldloca, genericDefault));
                        c.Add(Instruction.Create(OpCodes.Initobj, genericTypeSpec));
                        c.Add(Instruction.Create(OpCodes.Ldloc, genericDefault));
                        c.Add(Instruction.Create(OpCodes.Box, genericTypeSpec));
                    }
                    else
                    {
                        // hidden Class17 callback objects are bypassed by EmitCallSite
                        c.Add(Instruction.Create(OpCodes.Ldnull));
                    }
                    c.Add(Instruction.Create(OpCodes.Stelem_Ref));
                }
                else if (kind == 3) // byref / out: accessed through the descriptor map
                {
                    continue;
                }
                else
                {
                    throw new InvalidOperationException($"unsupported VM argument kind {kind}.");
                }
            }

            var targets = new HashSet<int> { 0 };
            for (var k = 0; k < program.Insns.Length; k++)
            {
                var role = roles[program.Insns[k].Handler];
                if (role == RegVmRole.Branch)
                {
                    int kind = dec.BranchKind[k];
                    if (kind == 5)
                    {
                        var ti = dec.BranchTable[k];
                        if (ti >= 0 && program.JumpTables != null && ti < program.JumpTables.Length &&
                            program.JumpTables[ti] != null)
                            for (var i = 0; i < program.JumpTables[ti].Length; i++)
                            {
                                var target = unchecked(program.JumpTables[ti][i] ^ (int)RegVmDecoder.MaskAtTable(program, k, i));
                                if (target >= 0 && target < program.Insns.Length)
                                    targets.Add(target);
                            }
                        // The VM's switch default is the already-incremented instruction pointer.
                        if (k + 1 < program.Insns.Length)
                            targets.Add(k + 1);
                    }
                    else if (dec.BranchTarget[k] >= 0)
                        targets.Add(dec.BranchTarget[k]);
                }
                else if (role == RegVmRole.Alu && !dec.AluImmForm[k] && (dec.AluWord[k] & 3) == 0 &&
                         ((dec.AluWord[k] >> 15) & 1) != 0)
                {
                    var t = unchecked(program.Insns[k].D ^ (int)RegVmDecoder.MaskAt(program, k));
                    if (t >= 0 && t < program.Insns.Length)
                        targets.Add(t);
                }
            }

            var labels = new Dictionary<int, Instruction>();
            foreach (var t in targets)
                labels[t] = Instruction.Create(OpCodes.Nop);
            var descriptors = new Dictionary<int, int>();
            foreach (var insn in program.Insns)
                if (roles[insn.Handler] == RegVmRole.ExNew)
                    descriptors[insn.A] = insn.B; // descriptor slot -> object slot
            var descMap = new Dictionary<int, DescRef>();
            var byRefIdx = 0;
            for (var i = 0; i < argCount; i++)
            {
                if (program.ArgKinds[i] != 3)
                    continue;
                var slot = program.ByRefSlots != null && byRefIdx < program.ByRefSlots.Length
                    ? program.ByRefSlots[byRefIdx] : -1;
                byRefIdx++;
                if (slot >= 0)
                    descMap[slot] = new DescRef
                    {
                        IsByRef = true, Index = i,
                        TypeEnum = TypeEnumOf(stub.Parameters[i].Type)
                    };
            }
            var ctx = new EmitContext
            {
                Module = module, Program = program, Decoded = dec, Roles = roles, Body = body, R = r, Obj = obj,
                Labels = labels, Descriptors = descriptors, GenericOwner = stub.GenericParameters.Count > 0,
                Stub = stub, DescMap = descMap
            };
            var plan = BuildExceptionPlan(program, roles, dec, module, stub);
            if (plan != null)
            {
                targets.Add(plan.ProtectedStart);
                targets.Add(plan.CatchBodyStart);
                targets.Add(plan.FinallyBodyStart);
                targets.Add(plan.ContinuationPc);
                foreach (var t in new[] { plan.ProtectedStart, plan.CatchBodyStart, plan.FinallyBodyStart, plan.ContinuationPc })
                    if (!labels.ContainsKey(t))
                        labels[t] = Instruction.Create(OpCodes.Nop);
            }
            void EmitOne(int k)
            {
                if (targets.Contains(k))
                    c.Add(labels[k]);
                var ins = program.Insns[k];
                var role = roles[ins.Handler];
                switch (role)
                {
                    case RegVmRole.LdImm32: // r[A] = (long)(int)imm
                        BeginStoreReg(c, r, ins.A);
                        c.Add(Instruction.Create(OpCodes.Ldc_I8, (long)unchecked((int)ins.Imm)));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.LdImm64: // r[A] = imm
                        BeginStoreReg(c, r, ins.A);
                        c.Add(Instruction.Create(OpCodes.Ldc_I8, ins.Imm));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.Mov:
                        BeginStoreReg(c, r, ins.A);
                        LoadReg(c, r, ins.B);
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.MovObj:
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.A);
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.B);
                        c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                        c.Add(Instruction.Create(OpCodes.Stelem_Ref));
                        break;
                    case RegVmRole.NullObj:
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.A);
                        c.Add(Instruction.Create(OpCodes.Ldnull));
                        c.Add(Instruction.Create(OpCodes.Stelem_Ref));
                        break;
                    case RegVmRole.ConstObj:
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.A);
                        EmitConstant(c, program, (int)ins.Imm);
                        c.Add(Instruction.Create(OpCodes.Stelem_Ref));
                        break;
                    case RegVmRole.ConstRtObj:
                        EmitRuntimeObject(ctx, ins);
                        break;
                    case RegVmRole.Div32:
                        BeginStoreReg(c, r, ins.A);
                        LoadReg32(c, r, ins.B);
                        LoadReg32(c, r, ins.C);
                        c.Add(Instruction.Create(OpCodes.Div));
                        c.Add(Instruction.Create(OpCodes.Conv_I8));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.Rem32:
                        BeginStoreReg(c, r, ins.A);
                        LoadReg32(c, r, ins.B);
                        LoadReg32(c, r, ins.C);
                        c.Add(Instruction.Create(OpCodes.Rem));
                        c.Add(Instruction.Create(OpCodes.Conv_I8));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.Trunc32:
                        BeginStoreReg(c, r, ins.A);
                        LoadReg32(c, r, ins.B);
                        c.Add(Instruction.Create(OpCodes.Conv_I8));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.UInt32:
                        BeginStoreReg(c, r, ins.A);
                        LoadReg(c, r, ins.B);
                        c.Add(Instruction.Create(OpCodes.Conv_U4));
                        c.Add(Instruction.Create(OpCodes.Conv_U8));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.Byte32:
                        BeginStoreReg(c, r, ins.A);
                        LoadReg(c, r, ins.B);
                        c.Add(Instruction.Create(OpCodes.Conv_U1));
                        c.Add(Instruction.Create(OpCodes.Conv_I8));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.NewByteArr:
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.A);
                        LoadReg32(c, r, ins.B);
                        c.Add(Instruction.Create(OpCodes.Newarr, module.CorLibTypes.Byte.TypeDefOrRef));
                        c.Add(Instruction.Create(OpCodes.Stelem_Ref));
                        break;
                    case RegVmRole.Throw:
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.B);
                        c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                        c.Add(Instruction.Create(OpCodes.Castclass, ExceptionType(module)));
                        c.Add(Instruction.Create(OpCodes.Throw));
                        break;
                    case RegVmRole.CallbackVoid:
                        EmitCallbackVoid(ctx, ins);
                        break;
                    case RegVmRole.CallbackObj:
                        EmitCallbackObj(ctx, ins, program.Callbacks);
                        break;
                    case RegVmRole.Callback3:
                        EmitCallback3(ctx, ins);
                        break;
                    case RegVmRole.CallbackLong:
                        EmitCallbackLong(ctx, ins);
                        break;
                    case RegVmRole.CallbackLongVoid:
                        EmitCallbackLongVoid(ctx, ins);
                        break;
                    case RegVmRole.CallbackClass41:
                        EmitCallbackObj(ctx, ins, program.Class41Callbacks);
                        break;
                    case RegVmRole.ArrayGet:
                        EmitArrayGet(ctx, ins);
                        break;
                    case RegVmRole.ArrayLen:
                        BeginStoreReg(c, r, ins.A);
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.B);
                        c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                        var arrayType = module.CorLibTypes.GetTypeRef("System", "Array");
                        c.Add(Instruction.Create(OpCodes.Castclass, arrayType));
                        c.Add(Instruction.Create(OpCodes.Callvirt, new MemberRefUser(module, "get_Length",
                            MethodSig.CreateInstance(module.CorLibTypes.Int32), arrayType)));
                        c.Add(Instruction.Create(OpCodes.Conv_I8));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.ArraySet:
                        EmitArraySet(ctx, ins);
                        break;
                    case RegVmRole.Return:
                        EmitReturnValue(ctx, stub, () => LoadReg(c, r, ins.B));
                        break;
                    case RegVmRole.RetVoid:
                        EmitReturnValue(ctx, stub, () => c.Add(Instruction.Create(OpCodes.Ldc_I8, 0L)));
                        break;
                    case RegVmRole.ReturnObj:
                        EmitReturnObject(ctx, stub, ins.B);
                        break;
                    case RegVmRole.F64Add:
                    case RegVmRole.F64Sub:
                    case RegVmRole.F64Mul:
                    case RegVmRole.F64Div:
                        EmitF64(ctx, ins, role);
                        break;
                    case RegVmRole.Rem64:
                        BeginStoreReg(c, r, ins.A);
                        LoadReg(c, r, ins.B);
                        LoadReg(c, r, ins.C);
                        c.Add(Instruction.Create(OpCodes.Rem_Un));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        break;
                    case RegVmRole.CallbackClass41Long:
                        EmitCallbackClass41Long(ctx, ins);
                        break;
                    case RegVmRole.Callback3D:
                        EmitCallback3D(ctx, ins);
                        break;
                    case RegVmRole.DescCopy:
                        if (ctx.DescMap.TryGetValue(ins.B, out var srcDesc))
                            ctx.DescMap[ins.A] = new DescRef { IsByRef = srcDesc.IsByRef, Index = srcDesc.Index, TypeEnum = srcDesc.TypeEnum };
                        else
                            ctx.DescMap.Remove(ins.A);
                        break;
                    case RegVmRole.DescMatch:
                        EmitDescRead(ctx, ins.B, ins.A);
                        break;
                    case RegVmRole.ArrayGetObj:
                    {
                        var getValueArrayType = module.CorLibTypes.GetTypeRef("System", "Array");
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.A);
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.B);
                        c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                        c.Add(Instruction.Create(OpCodes.Castclass, getValueArrayType));
                        LoadReg32(c, r, ins.C);
                        c.Add(Instruction.Create(OpCodes.Callvirt, new MemberRefUser(module, "GetValue",
                            MethodSig.CreateInstance(module.CorLibTypes.Object, module.CorLibTypes.Int32), getValueArrayType)));
                        c.Add(Instruction.Create(OpCodes.Stelem_Ref));
                        break;
                    }
                    case RegVmRole.ExEntry:
                        // handler entry markers are consumed by EmitWithExceptionHandlers
                        break;
                    case RegVmRole.Convert:
                        EmitDescConvert(ctx, ins);
                        break;
                    case RegVmRole.Branch:
                        if (ctx.Decoded.BranchKind[k] == 7)
                            c.Add(Instruction.Create(OpCodes.Endfinally));
                        else if (ctx.Decoded.BranchKind[k] == 0 && ctx.Decoded.BranchTarget[k] == k + 1)
                            break; // fall-through trampoline: a br into a following try block is invalid IL
                        else
                            EmitBranch(ctx, k, ins);
                        break;
                    case RegVmRole.Alu:
                        EmitAlu(ctx, k, ins);
                        break;
                    case RegVmRole.CallSite:
                        EmitCallSite(ctx, (int)ins.Imm);
                        break;
                    case RegVmRole.ExNew:
                        if (ctx.Program.PlainInsns != null)
                        {
                            // newer builds: descriptor for a VM register value (kind 2)
                            ctx.DescMap[ins.A] = new DescRef
                            {
                                IsByRef = false, Index = ins.B, TypeEnum = (int)ins.Imm
                            };
                        }
                        // older builds: struct19_[A] = object-slot reference to obj[B]; the descriptor is
                        // only used by ExCall17 / ExCall20, resolved statically in the pre-pass.
                        break;
                    case RegVmRole.ExCall17:
                    {
                        // v = obj[C]; obj[descriptor(B)] = v; obj[A] = v;
                        var slot = ResolveDescriptor(ctx, ins.B);
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, slot);
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.C);
                        c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                        c.Add(Instruction.Create(OpCodes.Stelem_Ref));
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.A);
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.C);
                        c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                        c.Add(Instruction.Create(OpCodes.Stelem_Ref));
                        break;
                    }
                    case RegVmRole.ExCall20:
                    {
                        // obj[A] = obj[descriptor(B)]
                        var slot = ResolveDescriptor(ctx, ins.B);
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, ins.A);
                        c.Add(Instruction.Create(OpCodes.Ldloc, obj));
                        EmitInt(c, slot);
                        c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                        c.Add(Instruction.Create(OpCodes.Stelem_Ref));
                        break;
                    }
                    default:
                        throw new InvalidOperationException(
                            $"unsupported VM handler {ins.Handler} ({role}).");
                }
            }

            if (plan == null)
            {
                for (var k = 0; k < program.Insns.Length; k++)
                    EmitOne(k);
            }
            else
            {
                EmitWithExceptionHandlers(ctx, plan, EmitOne);
            }

            EmitDefaultReturn(c, stub);
            LeaveProtectedRegions(body);
            if (!MaxStackCalculator.GetMaxStack(c, body.ExceptionHandlers, out var maxStack))
                throw new InvalidOperationException("generated IL has an inconsistent evaluation stack.");
            body.MaxStack = (ushort)Math.Min(ushort.MaxValue, Math.Max(8u, maxStack));
            return body;
        }

        /// <summary>
        ///     The VM jumps in and out of its regions freely, IL does not: a jump out of a try or catch block has to
        ///     be a leave, and nothing else may cross the boundary.
        /// </summary>
        internal static void LeaveProtectedRegions(CilBody body)
        {
            if (!body.HasExceptionHandlers)
                return;
            var code = body.Instructions;
            var index = new Dictionary<Instruction, int>();
            for (var i = 0; i < code.Count; i++)
                index[code[i]] = i;
            int At(Instruction instruction) => instruction == null ? code.Count : index[instruction];
            var regions = body.ExceptionHandlers.SelectMany(x => new[]
            {
                (Start: At(x.TryStart), End: At(x.TryEnd), IsFinally: false),
                (Start: At(x.HandlerStart), End: At(x.HandlerEnd),
                    IsFinally: x.HandlerType is ExceptionHandlerType.Finally or ExceptionHandlerType.Fault)
            }).ToList();

            for (var i = 0; i < code.Count; i++)
            {
                var inside = regions.Where(x => i >= x.Start && i < x.End).ToList();
                if (inside.Count == 0)
                    continue;
                if (code[i].OpCode.Code == Code.Ret)
                    throw new InvalidOperationException("the VM program returns from inside a protected region.");
                var targets = code[i].Operand switch
                {
                    Instruction target => new[] { At(target) },
                    IList<Instruction> list => list.Select(At).ToArray(),
                    _ => Array.Empty<int>()
                };
                var left = inside.Where(x => targets.Any(t => t < x.Start || t >= x.End)).ToList();
                if (left.Count == 0 || code[i].OpCode.Code == Code.Leave)
                    continue;
                if (code[i].OpCode.Code != Code.Br || left.Any(x => x.IsFinally))
                    throw new InvalidOperationException("the VM program jumps out of a protected region.");
                code[i].OpCode = OpCodes.Leave;
            }
        }

        private sealed class ExceptionPlan
        {
            public int ProtectedStart;
            public int CatchEntryPc;
            public int CatchBodyStart;
            public int FinallyEntryPc;
            public int FinallyBodyStart;
            public int EndFinallyPc;
            public int ContinuationPc;
            public int ExceptionSlot;
            public ITypeDefOrRef CatchType;
        }

        /// <summary>
        ///     Recognises the VM's structured exception layout: a try body followed by an ExEntry (catch) marker,
        ///     the catch body, an ExEntry (finally) marker, the finally body, a kind-7 branch (endfinally) and the
        ///     continuation. The protected ranges and handler clauses come from the VM's own exception table.
        /// </summary>
        private static ExceptionPlan BuildExceptionPlan(RegVmProgram program, RegVmRole[] roles,
            RegVmDecoded dec, ModuleDef module, MethodDef stub)
        {
            var exEntries = new List<int>();
            var endFinally = -1;
            for (var k = 0; k < program.Insns.Length; k++)
            {
                var ins = program.Insns[k];
                var role = roles[ins.Handler];
                if (role == RegVmRole.ExEntry)
                    exEntries.Add(k);
                else if (role == RegVmRole.Branch && dec.BranchKind[k] == 7 && endFinally < 0)
                    endFinally = k;
            }

            if (exEntries.Count == 0)
                return null;
            if (exEntries.Count != 2 || endFinally < 0)
                throw new InvalidOperationException(
                    $"unsupported VM exception layout (entries=[{string.Join(",", exEntries)}], end={endFinally}).");
            if (program.ExceptionRegionMap == null || program.ExceptionRegions == null)
                throw new InvalidOperationException("VM exception table is missing.");

            // One region protects the try body (its handler list has a catch frame); the other protects the
            // catch body and has only the finally frame. Each region ends one pc past its handler entry marker,
            // so the ExEntry at (region.End - 1) is that region's handler entry. Which ExEntry holds imm 0/1 is
            // not stable across protected builds.
            RegVmRegion tryRegion = null, finallyRegion = null;
            RegVmExceptionFrame catchFrame = null;
            foreach (var r in program.ExceptionRegionMap)
            {
                if (r.RegionIndex < 0 || r.RegionIndex >= program.ExceptionRegions.Length)
                    continue;
                RegVmExceptionFrame catchF = null, finallyF = null;
                foreach (var f in program.ExceptionRegions[r.RegionIndex])
                {
                    if (f.HandlerKind == 0 && catchF == null)
                        catchF = f;
                    else if (f.HandlerKind != 0 && finallyF == null)
                        finallyF = f;
                }
                if (catchF != null && tryRegion == null)
                {
                    tryRegion = r;
                    catchFrame = catchF;
                }
                else if (finallyF != null && finallyRegion == null)
                {
                    finallyRegion = r;
                }
            }
            if (tryRegion == null || finallyRegion == null || catchFrame == null)
                throw new InvalidOperationException("VM exception region has no catch/finally pair.");

            var catchEntry = tryRegion.End - 1;
            var finallyEntry = finallyRegion.End - 1;
            if (!exEntries.Contains(catchEntry) || !exEntries.Contains(finallyEntry) ||
                catchEntry + 1 >= finallyEntry || finallyEntry + 1 >= endFinally ||
                endFinally + 1 >= program.Insns.Length)
                throw new InvalidOperationException(
                    $"unsupported VM exception layout (catch={catchEntry}, finally={finallyEntry}, end={endFinally}).");

            var catchType = ResolveCatchType(module, program, catchFrame);
            return new ExceptionPlan
            {
                ProtectedStart = tryRegion.Start,
                CatchEntryPc = catchEntry,
                CatchBodyStart = catchEntry + 1,
                FinallyEntryPc = finallyEntry,
                FinallyBodyStart = finallyEntry + 1,
                EndFinallyPc = endFinally,
                ContinuationPc = endFinally + 1,
                ExceptionSlot = catchFrame.Slot,
                CatchType = catchType
            };
        }

        private static ITypeDefOrRef ResolveCatchType(ModuleDef module, RegVmProgram program,
            RegVmExceptionFrame frame)
        {
            string name;
            switch (frame.CatchKind)
            {
                case 0: name = "DivideByZeroException"; break;
                case 1: name = "ArithmeticException"; break;
                case 2: name = "SystemException"; break;
                case 4: name = "OverflowException"; break;
                case 5: name = "ArgumentOutOfRangeException"; break;
                case 6: name = "Exception"; break;
                case 3:
                {
                    var objs = program.RuntimeObjects;
                    if (objs != null && frame.TypeSlot >= 0 && frame.TypeSlot < objs.Length)
                    {
                        Type type = objs[frame.TypeSlot] as Type;
                        if (type == null && objs[frame.TypeSlot] is RuntimeTypeHandle h)
                            type = global::System.Type.GetTypeFromHandle(h);
                        if (type != null && FindType(module, type) is { } found)
                            return found;
                        if (type != null && type.Assembly == typeof(object).Assembly && !type.IsNested)
                            return new TypeRefUser(module, type.Namespace, type.Name, module.CorLibTypes.AssemblyRef);
                    }
                    throw new InvalidOperationException(
                        $"VM catch type slot {frame.TypeSlot} could not be resolved.");
                }
                default:
                    throw new InvalidOperationException($"unsupported VM catch kind {frame.CatchKind}.");
            }

            return new TypeRefUser(module, "System", name, module.CorLibTypes.AssemblyRef);
        }

        private static void EmitWithExceptionHandlers(EmitContext ctx, ExceptionPlan plan, Action<int> emitOne)
        {
            var c = ctx.Body.Instructions;
            var module = ctx.Module;

            for (var k = 0; k < plan.ProtectedStart; k++)
                emitOne(k);

            // inner try: [ProtectedStart, CatchEntryPc) ; the try ends with leave to the continuation
            emitOne(plan.ProtectedStart);
            for (var k = plan.ProtectedStart + 1; k < plan.CatchEntryPc; k++)
                emitOne(k);
            var tryStart = ctx.Labels[plan.ProtectedStart];
            var tryLeave = Instruction.Create(OpCodes.Leave, ctx.Labels[plan.ContinuationPc]);
            c.Add(tryLeave);

            // catch handler: exception arrives in the CLR exception object; store it into the VM object slot
            var exLocal = new Local(module.CorLibTypes.Object);
            ctx.Body.Variables.Add(exLocal);
            var handlerStart = Instruction.Create(OpCodes.Stloc, exLocal);
            c.Add(handlerStart);
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, plan.ExceptionSlot);
            c.Add(Instruction.Create(OpCodes.Ldloc, exLocal));
            c.Add(Instruction.Create(OpCodes.Stelem_Ref));
            emitOne(plan.CatchBodyStart);
            for (var k = plan.CatchBodyStart + 1; k < plan.FinallyEntryPc; k++)
                emitOne(k);
            c.Add(Instruction.Create(OpCodes.Leave, ctx.Labels[plan.ContinuationPc]));

            // finally handler
            var finallyStart = ctx.Labels[plan.FinallyBodyStart];
            emitOne(plan.FinallyBodyStart);
            for (var k = plan.FinallyBodyStart + 1; k < plan.EndFinallyPc; k++)
                emitOne(k);
            c.Add(Instruction.Create(OpCodes.Endfinally));
            var cont = ctx.Labels[plan.ContinuationPc];

            ctx.Body.ExceptionHandlers.Add(new ExceptionHandler
            {
                HandlerType = ExceptionHandlerType.Catch,
                CatchType = plan.CatchType,
                TryStart = tryStart,
                TryEnd = handlerStart,
                HandlerStart = handlerStart,
                HandlerEnd = finallyStart
            });
            ctx.Body.ExceptionHandlers.Add(new ExceptionHandler
            {
                HandlerType = ExceptionHandlerType.Finally,
                TryStart = tryStart,
                TryEnd = finallyStart,
                HandlerStart = finallyStart,
                HandlerEnd = cont
            });

            emitOne(plan.ContinuationPc);
            for (var k = plan.ContinuationPc + 1; k < ctx.Program.Insns.Length; k++)
                emitOne(k);
        }

        private sealed class EmitContext
        {
            public ModuleDef Module;
            public RegVmProgram Program;
            public RegVmDecoded Decoded;
            public RegVmRole[] Roles;
            public CilBody Body;
            public Local R;
            public Local Obj;
            public Local ObjTemp;
            public Dictionary<int, Instruction> Labels;
            public Dictionary<int, int> Descriptors;
            public bool GenericOwner;
            public MethodDef Stub;
            public Dictionary<int, DescRef> DescMap;
        }

        private sealed class DescRef
        {
            public bool IsByRef;
            public int Index;      // formal parameter index for byref, or VM register for value descriptors
            public int TypeEnum;   // VM type enum (11 = int32)
        }

        private static int ResolveDescriptor(EmitContext ctx, int slot)
        {
            if (ctx.Descriptors != null && ctx.Descriptors.TryGetValue(slot, out var target))
                return target;
            throw new InvalidOperationException($"VM exception descriptor {slot} was never created.");
        }

        private static ITypeDefOrRef ExceptionType(ModuleDef module) =>
            new TypeRefUser(module, "System", "Exception", module.CorLibTypes.AssemblyRef);

        private static void EmitRuntimeObject(EmitContext ctx, RegVmInsn ins)
        {
            var c = ctx.Body.Instructions;
            var index = (int)ins.Imm;
            var value = ctx.Program.RuntimeObjects != null && index >= 0 && index < ctx.Program.RuntimeObjects.Length
                ? ctx.Program.RuntimeObjects[index]
                : null;
            var type = value switch
            {
                Type t => t,
                RuntimeTypeHandle h => global::System.Type.GetTypeFromHandle(h),
                _ => null
            };
            if (type != null)
            {
                if (TryEmitType(ctx, ins.A, type, value))
                    return;
                throw new InvalidOperationException($"runtime type {type.FullName} not found in module.");
            }

            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.A);
            switch (value)
            {
                case null: c.Add(Instruction.Create(OpCodes.Ldnull)); break;
                case string s: c.Add(Instruction.Create(OpCodes.Ldstr, s)); break;
                default: throw new InvalidOperationException($"unsupported runtime object {value.GetType().Name}.");
            }
            c.Add(Instruction.Create(OpCodes.Stelem_Ref));
        }

        private static bool TryEmitType(EmitContext ctx, int slot, Type type, object value)
        {
            var token = FindType(ctx.Module, type);
            if (token == null)
                return false;

            var c = ctx.Body.Instructions;
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, slot);
            c.Add(Instruction.Create(OpCodes.Ldtoken, token));
            var typeRef = new TypeRefUser(ctx.Module, "System", "Type", ctx.Module.CorLibTypes.AssemblyRef);
            var rthRef = new TypeRefUser(ctx.Module, "System", "RuntimeTypeHandle", ctx.Module.CorLibTypes.AssemblyRef);
            if (value is RuntimeTypeHandle)
            {
                // The VM passes the raw handle (boxed into a Struct7) to Type.GetTypeFromHandle wrappers.
                c.Add(Instruction.Create(OpCodes.Box, rthRef));
            }
            else
            {
                var getTypeFromHandle = new MemberRefUser(ctx.Module, "GetTypeFromHandle",
                    MethodSig.CreateStatic(typeRef.ToTypeSig(), rthRef.ToTypeSig()), typeRef);
                c.Add(Instruction.Create(OpCodes.Call, getTypeFromHandle));
            }

            c.Add(Instruction.Create(OpCodes.Stelem_Ref));
            return true;
        }

        private static ITypeDefOrRef FindType(ModuleDef module, Type type)
        {
            var name = type.FullName?.Replace('+', '/'); // reflection and dnlib separate nested types differently
            return module.GetTypes().FirstOrDefault(x => x.FullName == name) ??
                   (ITypeDefOrRef)module.GetTypeRefs().FirstOrDefault(x => x.FullName == name);
        }

        /// <summary>Object slots hold references: a value (or a T that can be one) has to be boxed.</summary>
        private static void EmitBox(IList<Instruction> c, TypeSig type)
        {
            if (type.IsValueType || type.IsGenericParameter)
                c.Add(Instruction.Create(OpCodes.Box, type.ToTypeDefOrRef()));
        }

        // ---- callbacks (Class27 / Class41) -----------------------------------------------------------------

        private static MethodDef ResolveCallback(EmitContext ctx, RegVmCallback[] table, int index, int slot)
        {
            if (table == null || index < 0 || index >= table.Length)
                throw new InvalidOperationException($"callback index {index} out of range.");
            var cb = table[index];
            if (cb == null || cb.Slot != slot)
                throw new InvalidOperationException($"callback {index} is not slot {slot}.");
            var target = ctx.Module.GetTypes().SelectMany(t => t.Methods)
                .FirstOrDefault(m => m.Name == cb.Name && m.IsStatic && m.HasBody);
            if (target == null)
                throw new InvalidOperationException($"callback target {cb.Name} not found in module.");
            return target;
        }

        private static void EmitCallbackVoid(EmitContext ctx, RegVmInsn ins)
        {
            // v = obj[B]; cb(v); obj[A] = v;
            var c = ctx.Body.Instructions;
            var target = ResolveCallback(ctx, ctx.Program.Callbacks, (int)ins.Imm, 5);
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.A);
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.B);
            c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
            c.Add(Instruction.Create(OpCodes.Dup));
            c.Add(Instruction.Create(OpCodes.Stloc, TempObj(ctx)));
            c.Add(Instruction.Create(OpCodes.Stelem_Ref));
            c.Add(Instruction.Create(OpCodes.Ldloc, TempObj(ctx)));
            c.Add(Instruction.Create(OpCodes.Call, target));
            if (target.MethodSig.RetType.ElementType != ElementType.Void)
                c.Add(Instruction.Create(OpCodes.Pop));
        }

        private static Local TempObj(EmitContext ctx)
        {
            if (ctx.ObjTemp == null)
            {
                ctx.ObjTemp = new Local(ctx.Module.CorLibTypes.Object);
                ctx.Body.Variables.Add(ctx.ObjTemp);
            }

            return ctx.ObjTemp;
        }

        private static void EmitCallbackObj(EmitContext ctx, RegVmInsn ins, RegVmCallback[] table)
        {
            // obj[A] = cb();
            var c = ctx.Body.Instructions;
            var target = ResolveCallback(ctx, table, (int)ins.Imm, 4);
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.A);
            c.Add(Instruction.Create(OpCodes.Call, target));
            EmitBox(c, target.MethodSig.RetType);
            c.Add(Instruction.Create(OpCodes.Stelem_Ref));
        }

        private static void EmitCallback3(EmitContext ctx, RegVmInsn ins)
        {
            // v = r[C]; cb(obj[B], v); r[A] = v;
            var c = ctx.Body.Instructions;
            var target = ResolveCallback(ctx, ctx.Program.Callbacks, (int)ins.Imm, 3);
            BeginStoreReg(c, ctx.R, ins.A);
            LoadReg(c, ctx.R, ins.C);
            c.Add(Instruction.Create(OpCodes.Stelem_I8));
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.B);
            c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
            LoadReg(c, ctx.R, ins.C);
            c.Add(Instruction.Create(OpCodes.Call, target));
            if (target.MethodSig.RetType.ElementType != ElementType.Void)
                c.Add(Instruction.Create(OpCodes.Pop));
        }

        private static void EmitCallbackLong(EmitContext ctx, RegVmInsn ins)
        {
            // r[A] = cb(obj[B]);
            var c = ctx.Body.Instructions;
            var target = ResolveCallback(ctx, ctx.Program.Callbacks, (int)ins.Imm, 2);
            BeginStoreReg(c, ctx.R, ins.A);
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.B);
            c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
            c.Add(Instruction.Create(OpCodes.Call, target));
            if (target.MethodSig.RetType.ElementType != ElementType.I8)
                c.Add(Instruction.Create(OpCodes.Conv_I8));
            c.Add(Instruction.Create(OpCodes.Stelem_I8));
        }

        private static void EmitCallbackLongVoid(EmitContext ctx, RegVmInsn ins)
        {
            // v = r[B]; cb(v); r[A] = v;
            var c = ctx.Body.Instructions;
            var target = ResolveCallback(ctx, ctx.Program.Callbacks, (int)ins.Imm, 1);
            BeginStoreReg(c, ctx.R, ins.A);
            LoadReg(c, ctx.R, ins.B);
            c.Add(Instruction.Create(OpCodes.Stelem_I8));
            LoadReg(c, ctx.R, ins.B);
            c.Add(Instruction.Create(OpCodes.Call, target));
            if (target.MethodSig.RetType.ElementType != ElementType.Void)
                c.Add(Instruction.Create(OpCodes.Pop));
        }

        // ---- array helpers (Class21.smethod_0 / smethod_1) --------------------------------------------------

        private static MethodDef FindArrayHelper(EmitContext ctx, bool isSet)
        {
            foreach (var type in ctx.Module.GetTypes())
            foreach (var m in type.Methods)
            {
                if (!m.IsStatic || !m.HasBody || m.MethodSig == null)
                    continue;
                var p = m.MethodSig.Params;
                if (m.MethodSig.RetType.ElementType != ElementType.I8)
                    continue;
                if (p.Count != (isSet ? 4 : 3))
                    continue;
                if (p[0].FullName is not ("System.Array" or "System.Object"))
                    continue;
                if (p[1].ElementType != ElementType.I4)
                    continue;
                if (isSet && p[2].ElementType != ElementType.I8)
                    continue;
                if (p[p.Count - 1].ElementType != ElementType.ValueType)
                    continue;
                return m;
            }

            return null;
        }

        private static void EmitArrayGet(EmitContext ctx, RegVmInsn ins)
        {
            // r[A] = helper((Array)obj[B], (int)r[C], imm)
            var c = ctx.Body.Instructions;
            var helper = FindArrayHelper(ctx, false);
            if (helper == null)
                throw new InvalidOperationException("array helper (Array,int,enum) not found.");
            BeginStoreReg(c, ctx.R, ins.A);
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.B);
            c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
            c.Add(Instruction.Create(OpCodes.Castclass, ctx.Module.CorLibTypes.GetTypeRef("System", "Array")));
            LoadReg32(c, ctx.R, ins.C);
            EmitInt(c, (int)ins.Imm);
            c.Add(Instruction.Create(OpCodes.Call, helper));
            c.Add(Instruction.Create(OpCodes.Stelem_I8));
        }

        private static void EmitArraySet(EmitContext ctx, RegVmInsn ins)
        {
            // r[A] = helper((Array)obj[B], (int)r[C], r[D], imm)
            var c = ctx.Body.Instructions;
            var helper = FindArrayHelper(ctx, true);
            if (helper == null)
                throw new InvalidOperationException("array helper (Array,int,long,enum) not found.");
            BeginStoreReg(c, ctx.R, ins.A);
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.B);
            c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
            c.Add(Instruction.Create(OpCodes.Castclass, ctx.Module.CorLibTypes.GetTypeRef("System", "Array")));
            LoadReg32(c, ctx.R, ins.C);
            LoadReg(c, ctx.R, ins.D);
            EmitInt(c, (int)ins.Imm);
            c.Add(Instruction.Create(OpCodes.Call, helper));
            c.Add(Instruction.Create(OpCodes.Stelem_I8));
        }

        private static void EmitConstant(IList<Instruction> c, RegVmProgram program, int index)
        {
            if (program.Constants == null || index < 0 || index >= program.Constants.Length)
                throw new InvalidOperationException($"constant {index} does not exist.");
            var value = program.Constants[index];
            switch (value)
            {
                case null: c.Add(Instruction.Create(OpCodes.Ldnull)); break;
                case string s: c.Add(Instruction.Create(OpCodes.Ldstr, s)); break;
                default: throw new InvalidOperationException($"unsupported constant type {value.GetType().Name}.");
            }
        }

        private static void EmitInt(IList<Instruction> c, int value) =>
            c.Add(Instruction.Create(OpCodes.Ldc_I4, value));

        private static void LoadReg(IList<Instruction> c, Local r, int idx)
        {
            c.Add(Instruction.Create(OpCodes.Ldloc, r));
            EmitInt(c, idx);
            c.Add(Instruction.Create(OpCodes.Ldelem_I8));
        }

        private static void LoadReg32(IList<Instruction> c, Local r, int idx)
        {
            LoadReg(c, r, idx);
            c.Add(Instruction.Create(OpCodes.Conv_I4));
        }

        private static void BeginStoreReg(IList<Instruction> c, Local r, int idx)
        {
            c.Add(Instruction.Create(OpCodes.Ldloc, r));
            EmitInt(c, idx);
        }

        private static int TypeEnumOf(TypeSig sig)
        {
            if (sig == null)
                return 11;
            if (sig is ByRefSig br)
                sig = br.Next;
            switch (sig.ElementType)
            {
                case ElementType.I1: return 0;
                case ElementType.I2: return 5;
                case ElementType.I4: return 11;
                case ElementType.I8: return 2;
                case ElementType.U1: return 15;
                case ElementType.U2: return 14;
                case ElementType.U4: return 7;
                case ElementType.U8: return 6;
                case ElementType.R4: return 9;
                case ElementType.R8: return 13;
                case ElementType.Boolean: return 12;
                case ElementType.Char: return 4;
                default: return 11;
            }
        }

        /// <summary>The VM's typed conversion: truncate to the type, then widen back to the 64-bit register.</summary>
        private static void EmitNormalizeType(IList<Instruction> c, ModuleDef module, int typeEnum)
        {
            switch (typeEnum)
            {
                case 0: c.Add(Instruction.Create(OpCodes.Conv_I1)); break;
                case 4:
                case 14: c.Add(Instruction.Create(OpCodes.Conv_U2)); break;
                case 5: c.Add(Instruction.Create(OpCodes.Conv_I2)); break;
                case 7:
                case 11: c.Add(Instruction.Create(OpCodes.Conv_I4)); break;
                case 9:
                    c.Add(Instruction.Create(OpCodes.Call, BitConverterMethod(module, "Int64BitsToDouble",
                        module.CorLibTypes.Double, module.CorLibTypes.Int64)));
                    c.Add(Instruction.Create(OpCodes.Conv_R4));
                    c.Add(Instruction.Create(OpCodes.Call, BitConverterMethod(module, "DoubleToInt64Bits",
                        module.CorLibTypes.Int64, module.CorLibTypes.Double)));
                    return;
                case 12:
                    c.Add(Instruction.Create(OpCodes.Conv_U1));
                    c.Add(Instruction.Create(OpCodes.Ldc_I4_0));
                    c.Add(Instruction.Create(OpCodes.Cgt_Un));
                    break;
                case 15: c.Add(Instruction.Create(OpCodes.Conv_U1)); break;
                default: return;
            }

            c.Add(Instruction.Create(OpCodes.Conv_I8));
        }

        private static ElementType ByRefElement(EmitContext ctx, DescRef d) =>
            (ctx.Stub.Parameters[d.Index].Type as ByRefSig)?.Next.ElementType ?? ElementType.End;

        private static void EmitDescRead(EmitContext ctx, int descSlot, int destReg)
        {
            var c = ctx.Body.Instructions;
            if (!ctx.DescMap.TryGetValue(descSlot, out var d))
                throw new InvalidOperationException($"descriptor slot {descSlot} is not defined.");
            BeginStoreReg(c, ctx.R, destReg);
            if (d.IsByRef)
            {
                var element = ByRefElement(ctx, d);
                c.Add(Instruction.Create(OpCodes.Ldarg, ctx.Stub.Parameters[d.Index]));
                c.Add(Instruction.Create(element switch
                {
                    ElementType.I4 or ElementType.U4 => OpCodes.Ldind_I4, // the VM sign extends uint
                    ElementType.I8 or ElementType.U8 => OpCodes.Ldind_I8,
                    ElementType.U1 or ElementType.Boolean => OpCodes.Ldind_U1,
                    ElementType.I1 => OpCodes.Ldind_I1,
                    ElementType.U2 or ElementType.Char => OpCodes.Ldind_U2,
                    ElementType.I2 => OpCodes.Ldind_I2,
                    ElementType.R4 => OpCodes.Ldind_R4,
                    ElementType.R8 => OpCodes.Ldind_R8,
                    _ => throw new InvalidOperationException($"unsupported by-ref argument type {element}.")
                }));
                if (element is ElementType.R4 or ElementType.R8)
                    c.Add(Instruction.Create(OpCodes.Call, BitConverterMethod(ctx.Module, "DoubleToInt64Bits",
                        ctx.Module.CorLibTypes.Int64, ctx.Module.CorLibTypes.Double)));
                else if (element is not (ElementType.I8 or ElementType.U8))
                    c.Add(Instruction.Create(OpCodes.Conv_I8));
            }
            else
            {
                LoadReg(c, ctx.R, d.Index);
            }
            c.Add(Instruction.Create(OpCodes.Stelem_I8));
        }

        private static void EmitDescConvert(EmitContext ctx, RegVmInsn ins)
        {
            var c = ctx.Body.Instructions;
            if (!ctx.DescMap.TryGetValue(ins.B, out var d))
                throw new InvalidOperationException($"descriptor slot {ins.B} is not defined.");
            BeginStoreReg(c, ctx.R, ins.A);
            LoadReg(c, ctx.R, ins.C);
            EmitNormalizeType(c, ctx.Module, d.TypeEnum);
            c.Add(Instruction.Create(OpCodes.Stelem_I8));
            // write the converted value back through the descriptor
            if (d.IsByRef)
            {
                var element = ByRefElement(ctx, d);
                c.Add(Instruction.Create(OpCodes.Ldarg, ctx.Stub.Parameters[d.Index]));
                LoadReg(c, ctx.R, ins.A);
                if (element is ElementType.R4 or ElementType.R8)
                    c.Add(Instruction.Create(OpCodes.Call, BitConverterMethod(ctx.Module, "Int64BitsToDouble",
                        ctx.Module.CorLibTypes.Double, ctx.Module.CorLibTypes.Int64)));
                else if (element is not (ElementType.I8 or ElementType.U8))
                    c.Add(Instruction.Create(OpCodes.Conv_I4));
                c.Add(Instruction.Create(element switch
                {
                    ElementType.I4 or ElementType.U4 => OpCodes.Stind_I4,
                    ElementType.I8 or ElementType.U8 => OpCodes.Stind_I8,
                    ElementType.U1 or ElementType.I1 or ElementType.Boolean => OpCodes.Stind_I1,
                    ElementType.U2 or ElementType.I2 or ElementType.Char => OpCodes.Stind_I2,
                    ElementType.R4 => OpCodes.Stind_R4,
                    ElementType.R8 => OpCodes.Stind_R8,
                    _ => throw new InvalidOperationException($"unsupported by-ref argument type {element}.")
                }));
            }
            else
            {
                BeginStoreReg(c, ctx.R, d.Index);
                LoadReg(c, ctx.R, ins.A);
                c.Add(Instruction.Create(OpCodes.Stelem_I8));
            }
        }

        private static void EmitReturnObject(EmitContext ctx, MethodDef stub, int objSlot)
        {
            var c = ctx.Body.Instructions;
            var ret = stub.MethodSig.RetType;
            if (ret.ElementType != ElementType.Void)
            {
                c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
                EmitInt(c, objSlot);
                c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                if (ret.ElementType != ElementType.Object) // castclass for a reference type, unbox + load otherwise
                    c.Add(Instruction.Create(OpCodes.Unbox_Any, ret.ToTypeDefOrRef()));
            }

            c.Add(Instruction.Create(OpCodes.Ret));
        }

        private static MemberRefUser BitConverterMethod(ModuleDef module, string name, TypeSig ret, TypeSig arg)
        {
            var bc = new TypeRefUser(module, "System", "BitConverter", module.CorLibTypes.AssemblyRef);
            return new MemberRefUser(module, name, MethodSig.CreateStatic(ret, arg), bc);
        }

        private static void EmitF64(EmitContext ctx, RegVmInsn ins, RegVmRole role)
        {
            var c = ctx.Body.Instructions;
            var toDouble = BitConverterMethod(ctx.Module, "Int64BitsToDouble", ctx.Module.CorLibTypes.Double,
                ctx.Module.CorLibTypes.Int64);
            var fromDouble = BitConverterMethod(ctx.Module, "DoubleToInt64Bits", ctx.Module.CorLibTypes.Int64,
                ctx.Module.CorLibTypes.Double);
            BeginStoreReg(c, ctx.R, ins.A);
            LoadReg(c, ctx.R, ins.B);
            c.Add(Instruction.Create(OpCodes.Call, toDouble));
            LoadReg(c, ctx.R, ins.C);
            c.Add(Instruction.Create(OpCodes.Call, toDouble));
            var op = role == RegVmRole.F64Add ? OpCodes.Add :
                role == RegVmRole.F64Sub ? OpCodes.Sub :
                role == RegVmRole.F64Mul ? OpCodes.Mul : OpCodes.Div;
            c.Add(Instruction.Create(op));
            c.Add(Instruction.Create(OpCodes.Call, fromDouble));
            c.Add(Instruction.Create(OpCodes.Stelem_I8));
        }

        private static void EmitCallbackClass41Long(EmitContext ctx, RegVmInsn ins)
        {
            var c = ctx.Body.Instructions;
            var target = ResolveCallback(ctx, ctx.Program.Class41Callbacks, (int)ins.Imm, 1);
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.A);
            LoadReg(c, ctx.R, ins.B);
            c.Add(Instruction.Create(OpCodes.Call, target));
            EmitBox(c, target.MethodSig.RetType);
            c.Add(Instruction.Create(OpCodes.Stelem_Ref));
        }

        private static void EmitCallback3D(EmitContext ctx, RegVmInsn ins)
        {
            var c = ctx.Body.Instructions;
            var target = ResolveCallback(ctx, ctx.Program.Callbacks, (int)ins.Imm, 3);
            BeginStoreReg(c, ctx.R, ins.A);
            LoadReg(c, ctx.R, ins.D);
            c.Add(Instruction.Create(OpCodes.Stelem_I8));
            c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
            EmitInt(c, ins.B);
            c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
            LoadReg(c, ctx.R, ins.D);
            c.Add(Instruction.Create(OpCodes.Call, target));
            if (target.MethodSig.RetType.ElementType != ElementType.Void)
                c.Add(Instruction.Create(OpCodes.Pop));
        }

        private static void EmitReturnValue(EmitContext ctx, MethodDef stub, Action pushValue)
        {
            var c = ctx.Body.Instructions;
            var ret = stub.MethodSig.RetType;
            if (ret.ElementType == ElementType.Void)
            {
                c.Add(Instruction.Create(OpCodes.Ret));
                return;
            }

            pushValue();
            ConvertFromLong(c, ret, ctx.Module);
            c.Add(Instruction.Create(OpCodes.Ret));
        }

        private static void EmitDefaultReturn(IList<Instruction> c, MethodDef stub)
        {
            // Only a program that can run past its last instruction needs one.
            if (c[c.Count - 1].OpCode.FlowControl is FlowControl.Branch or FlowControl.Return or FlowControl.Throw)
                return;
            var ret = stub.MethodSig.RetType;
            if (ret.ElementType != ElementType.Void)
            {
                if (!ret.IsValueType)
                    c.Add(Instruction.Create(OpCodes.Ldnull));
                else if (ret.ElementType == ElementType.I8 || ret.ElementType == ElementType.U8)
                    c.Add(Instruction.Create(OpCodes.Ldc_I8, 0L));
                else
                    c.Add(Instruction.Create(OpCodes.Ldc_I4_0));
            }

            c.Add(Instruction.Create(OpCodes.Ret));
        }

        private static void ConvertFromLong(IList<Instruction> c, TypeSig ret, ModuleDef module)
        {
            switch (ret.ElementType)
            {
                case ElementType.R8:
                {
                    var bc = new TypeRefUser(module, "System", "BitConverter", module.CorLibTypes.AssemblyRef);
                    c.Add(Instruction.Create(OpCodes.Call, new MemberRefUser(module, "Int64BitsToDouble",
                        MethodSig.CreateStatic(module.CorLibTypes.Double, module.CorLibTypes.Int64), bc)));
                    return;
                }
                case ElementType.I8:
                case ElementType.U8:
                    return;
                case ElementType.Boolean:
                    c.Add(Instruction.Create(OpCodes.Conv_I4));
                    c.Add(Instruction.Create(OpCodes.Ldc_I4_0));
                    c.Add(Instruction.Create(OpCodes.Cgt_Un));
                    return;
                case ElementType.I4:
                case ElementType.U4:
                case ElementType.I2:
                case ElementType.U2:
                case ElementType.I1:
                case ElementType.U1:
                    c.Add(Instruction.Create(OpCodes.Conv_I4));
                    if (ret.ElementType == ElementType.I2) c.Add(Instruction.Create(OpCodes.Conv_I2));
                    else if (ret.ElementType == ElementType.U2) c.Add(Instruction.Create(OpCodes.Conv_U2));
                    else if (ret.ElementType == ElementType.I1) c.Add(Instruction.Create(OpCodes.Conv_I1));
                    else if (ret.ElementType == ElementType.U1) c.Add(Instruction.Create(OpCodes.Conv_U1));
                    return;
                default:
                    throw new InvalidOperationException($"unsupported return type {ret.ElementType}.");
            }
        }

        private static void EmitBranch(EmitContext ctx, int k, RegVmInsn ins)
        {
            var c = ctx.Body.Instructions;
            var kind = ctx.Decoded.BranchKind[k];
            var target = ctx.Decoded.BranchTarget[k];
            Instruction br = null;
            switch (kind)
            {
                case 0:
                    br = Instruction.Create(OpCodes.Br, ctx.Labels[target]);
                    break;
                case 1:
                    LoadReg(c, ctx.R, ins.B);
                    br = Instruction.Create(OpCodes.Brtrue, ctx.Labels[target]);
                    break;
                case 2:
                    LoadReg(c, ctx.R, ins.B);
                    br = Instruction.Create(OpCodes.Brfalse, ctx.Labels[target]);
                    break;
                case 3:
                case 4:
                    c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
                    EmitInt(c, ins.B);
                    c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                    br = Instruction.Create(kind == 3 ? OpCodes.Brtrue : OpCodes.Brfalse, ctx.Labels[target]);
                    break;
                case 5:
                {
                    // switch on r[B] through the VM's jump table; default continues after the switch
                    var ti = ctx.Decoded.BranchTable[k];
                    if (ti < 0 || ctx.Program.JumpTables == null || ti >= ctx.Program.JumpTables.Length ||
                        ctx.Program.JumpTables[ti] == null)
                        throw new InvalidOperationException($"VM jump table {ti} not found.");
                    var table = ctx.Program.JumpTables[ti];
                    var defaultTarget = k + 1 < ctx.Program.Insns.Length ? k + 1 : 0;
                    var switchTargets = new Instruction[table.Length];
                    for (var i = 0; i < table.Length; i++)
                    {
                        var t = unchecked(table[i] ^ (int)RegVmDecoder.MaskAtTable(ctx.Program, k, i));
                        switchTargets[i] = t >= 0 && t < ctx.Program.Insns.Length
                            ? ctx.Labels[t]
                            : ctx.Labels[defaultTarget];
                    }
                    LoadReg32(c, ctx.R, ins.B);
                    c.Add(Instruction.Create(OpCodes.Switch, switchTargets));
                    c.Add(Instruction.Create(OpCodes.Br, ctx.Labels[defaultTarget]));
                    break;
                }
                default:
                    throw new InvalidOperationException($"unsupported branch kind {kind}.");
            }

            if (br != null)
                c.Add(br);
        }

        // ---- ALU (meta-op) ---------------------------------------------------------------------------------

        private static void EmitAlu(EmitContext ctx, int k, RegVmInsn ins)
        {
            var c = ctx.Body.Instructions;
            if (ctx.Decoded.AluImmForm[k])
            {
                var n = ctx.Decoded.AluWord[k];
                var sel = (int)((n >> 12) & 3);
                var x = sel == 0 ? ins.B : sel == 1 ? ins.C : ins.D;
                var op = (int)((n >> 4) & 0xF);
                var imm32 = unchecked((int)ins.Imm);
                var rev = ((n >> 3) & 1) != 0;
                BeginStoreReg(c, ctx.R, ins.A);
                // Class40.smethod_13 selects (reg OP imm); otherwise the VM computes (imm OP reg).
                if (rev)
                {
                    LoadReg32(c, ctx.R, x);
                    c.Add(Instruction.Create(OpCodes.Ldc_I4, imm32));
                }
                else
                {
                    c.Add(Instruction.Create(OpCodes.Ldc_I4, imm32));
                    LoadReg32(c, ctx.R, x);
                }

                c.Add(Instruction.Create(BinaryOpcode(op)));
                c.Add(Instruction.Create(OpCodes.Conv_I8));
                c.Add(Instruction.Create(OpCodes.Stelem_I8));
                return;
            }

            var w = ctx.Decoded.AluWord[k];
            var sub = (int)(w & 3);
            var is64 = ((w >> 2) & 1) != 0;
            var inv = ((w >> 3) & 1) != 0;
            var op1 = (int)((w >> 4) & 0xF);
            var op2 = (int)((w >> 8) & 0xF);
            var selA = (int)((w >> 12) & 3);
            var b14 = ((w >> 14) & 1) != 0;
            var b15 = ((w >> 15) & 1) != 0;
            var op3 = (int)((w >> 16) & 0xF);
            var b20 = ((w >> 20) & 1) != 0;
            var b21 = ((w >> 21) & 1) != 0;

            switch (sub)
            {
                case 0:
                {
                    int x, y;
                    switch (selA)
                    {
                        case 0: x = ins.A; y = ins.B; break;
                        case 1: x = ins.B; y = ins.A; break;
                        case 2: x = ins.B; y = ins.C; break;
                        default: x = ins.C; y = ins.A; break;
                    }

                    EmitCompare(c, ctx.R, op1, is64, x, y);
                    if (inv)
                    {
                        c.Add(Instruction.Create(OpCodes.Ldc_I4_0));
                        c.Add(Instruction.Create(OpCodes.Ceq));
                    }

                    var target = b15 ? unchecked(ins.D ^ (int)RegVmDecoder.MaskAt(ctx.Program, k)) : ins.D;
                    c.Add(Instruction.Create(OpCodes.Brtrue, ctx.Labels[target]));
                    return;
                }
                case 1:
                {
                    if (op2 == 15)
                    {
                        var (x, y) = Sel39(selA, ins.B, ins.C, ins.D);
                        if (inv) (x, y) = (y, x);
                        BeginStoreReg(c, ctx.R, ins.A);
                        EmitBinary(c, ctx.R, op1, is64, x, y);
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        return;
                    }

                    if (b20)
                    {
                        var (ax, ay, az) = Sel38(selA, ins.B, ins.C, ins.D);
                        var aw = PickHi(w, ax, ay, az);
                        BeginStoreReg(c, ctx.R, ins.A);
                        if ((w & 0x80000000000000UL) != 0)
                        {
                            // newer builds: op1(x, y) and op2(z, w4) are independent, then combined by op3.
                            var w4 = (int)((w & 0x7FFFFFFF000000UL) >> 24);
                            if (is64)
                            {
                                if (inv)
                                {
                                    LoadReg(c, ctx.R, ax);
                                    LoadReg(c, ctx.R, ay);
                                    EmitOperator(c, op1, is64);
                                    LoadReg(c, ctx.R, az);
                                    LoadReg(c, ctx.R, w4);
                                    EmitOperator(c, op2, is64);
                                }
                                else
                                {
                                    LoadReg(c, ctx.R, az);
                                    LoadReg(c, ctx.R, w4);
                                    EmitOperator(c, op2, is64);
                                    LoadReg(c, ctx.R, ax);
                                    LoadReg(c, ctx.R, ay);
                                    EmitOperator(c, op1, is64);
                                }
                                EmitOperator(c, op3, is64);
                            }
                            else
                            {
                                if (inv)
                                {
                                    LoadReg32(c, ctx.R, ax);
                                    LoadReg32(c, ctx.R, ay);
                                    EmitOperator(c, op1, is64);
                                    LoadReg32(c, ctx.R, az);
                                    LoadReg32(c, ctx.R, w4);
                                    EmitOperator(c, op2, is64);
                                }
                                else
                                {
                                    LoadReg32(c, ctx.R, az);
                                    LoadReg32(c, ctx.R, w4);
                                    EmitOperator(c, op2, is64);
                                    LoadReg32(c, ctx.R, ax);
                                    LoadReg32(c, ctx.R, ay);
                                    EmitOperator(c, op1, is64);
                                }
                                EmitOperator(c, op3, is64);
                                c.Add(Instruction.Create(OpCodes.Conv_I8));
                            }
                        }
                        else if (is64)
                        {
                            // t = op1(x, y); t2 = inv ? op2(z, t) : op2(t, z); res = b21 ? op3(w, t2) : op3(t2, w)
                            if (b21) LoadReg(c, ctx.R, aw);
                            if (inv) LoadReg(c, ctx.R, az);
                            LoadReg(c, ctx.R, ax);
                            LoadReg(c, ctx.R, ay);
                            EmitOperator(c, op1, is64);
                            if (!inv) LoadReg(c, ctx.R, az);
                            EmitOperator(c, op2, is64);
                            if (!b21) LoadReg(c, ctx.R, aw);
                            EmitOperator(c, op3, is64);
                        }
                        else
                        {
                            if (b21) LoadReg32(c, ctx.R, aw);
                            if (inv) LoadReg32(c, ctx.R, az);
                            LoadReg32(c, ctx.R, ax);
                            LoadReg32(c, ctx.R, ay);
                            EmitOperator(c, op1, is64);
                            if (!inv) LoadReg32(c, ctx.R, az);
                            EmitOperator(c, op2, is64);
                            if (!b21) LoadReg32(c, ctx.R, aw);
                            EmitOperator(c, op3, is64);
                            c.Add(Instruction.Create(OpCodes.Conv_I8));
                        }

                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        return;
                    }

                    {
                        var (ax, ay, az) = Sel38(selA, ins.B, ins.C, ins.D);
                        BeginStoreReg(c, ctx.R, ins.A);
                        if (is64)
                        {
                            if (inv)
                            {
                                LoadReg(c, ctx.R, az);
                                LoadReg(c, ctx.R, ax);
                                LoadReg(c, ctx.R, ay);
                                EmitOperator(c, op1, is64);
                                EmitOperator(c, op2, is64);
                            }
                            else
                            {
                                LoadReg(c, ctx.R, ax);
                                LoadReg(c, ctx.R, ay);
                                EmitOperator(c, op1, is64);
                                LoadReg(c, ctx.R, az);
                                EmitOperator(c, op2, is64);
                            }
                        }
                        else
                        {
                            if (inv)
                            {
                                LoadReg32(c, ctx.R, az);
                                LoadReg32(c, ctx.R, ax);
                                LoadReg32(c, ctx.R, ay);
                                EmitOperator(c, op1, is64);
                                EmitOperator(c, op2, is64);
                            }
                            else
                            {
                                LoadReg32(c, ctx.R, ax);
                                LoadReg32(c, ctx.R, ay);
                                EmitOperator(c, op1, is64);
                                LoadReg32(c, ctx.R, az);
                                EmitOperator(c, op2, is64);
                            }

                            c.Add(Instruction.Create(OpCodes.Conv_I8));
                        }

                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        return;
                    }
                }
                case 3:
                {
                    if (b20)
                        throw new InvalidOperationException("VM memory ALU form (sub 3, bit20) is not translated.");
                    if (!b14 && op2 == 15)
                    {
                        var x = selA == 1 ? ins.C : selA == 2 ? ins.D : ins.B;
                        BeginStoreReg(c, ctx.R, ins.A);
                        EmitUnary(c, ctx.R, op1, is64, x);
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        return;
                    }

                    if (b14 && op1 == 15)
                    {
                        var (x, y) = Sel39(selA, ins.B, ins.C, ins.D);
                        BeginStoreReg(c, ctx.R, ins.A);
                        EmitCompare(c, ctx.R, op2, is64, x, y);
                        c.Add(Instruction.Create(OpCodes.Conv_I8));
                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        return;
                    }

                    {
                        var (x, y) = Sel42(selA, ins.B, ins.C, ins.D);
                        BeginStoreReg(c, ctx.R, ins.A);
                        if (is64)
                        {
                            if (inv)
                            {
                                LoadReg(c, ctx.R, y);
                                EmitUnary(c, ctx.R, op1, true, x);
                            }
                            else
                            {
                                EmitUnary(c, ctx.R, op1, true, x);
                                LoadReg(c, ctx.R, y);
                            }

                            EmitOperator(c, op2, is64);
                        }
                        else
                        {
                            if (inv)
                            {
                                LoadReg32(c, ctx.R, y);
                                LoadReg32(c, ctx.R, x);
                                c.Add(Instruction.Create(UnaryOpcode(op1)));
                            }
                            else
                            {
                                LoadReg32(c, ctx.R, x);
                                c.Add(Instruction.Create(UnaryOpcode(op1)));
                                LoadReg32(c, ctx.R, y);
                            }

                            EmitOperator(c, op2, is64);
                            c.Add(Instruction.Create(OpCodes.Conv_I8));
                        }

                        c.Add(Instruction.Create(OpCodes.Stelem_I8));
                        return;
                    }
                }
                default:
                    throw new InvalidOperationException($"unsupported ALU sub-op {sub}.");
            }
        }

        private static int PickHi(ulong w, int x, int y, int z)
        {
            var hi = (int)((w >> 22) & 3);
            switch (hi)
            {
                case 0: return x;
                case 1: return y;
                case 2: return z;
                default: return (int)((w & 0x7FFFFFFF000000UL) >> 24);
            }
        }

        private static void EmitBinary(IList<Instruction> c, Local r, int op, bool is64, int x, int y)
        {
            if (is64)
            {
                LoadReg(c, r, x);
                LoadReg(c, r, y);
                EmitOperator(c, op, true);
            }
            else
            {
                LoadReg32(c, r, x);
                LoadReg32(c, r, y);
                c.Add(Instruction.Create(BinaryOpcode(op)));
                c.Add(Instruction.Create(OpCodes.Conv_I8));
            }
        }

        private static void EmitUnary(IList<Instruction> c, Local r, int op, bool is64, int x)
        {
            LoadReg(c, r, x);
            if (is64)
            {
                c.Add(Instruction.Create(UnaryOpcode(op)));
            }
            else
            {
                c.Add(Instruction.Create(OpCodes.Conv_I4));
                c.Add(Instruction.Create(UnaryOpcode(op)));
                c.Add(Instruction.Create(OpCodes.Conv_I8));
            }
        }

        private static OpCode UnaryOpcode(int op) => op == 1 ? OpCodes.Not : OpCodes.Neg;

        private static void EmitOperator(IList<Instruction> c, int op, bool is64)
        {
            // IL shift instructions take an int32 shift count even for 64-bit values
            if (is64 && op is >= 6 and <= 8)
                c.Add(Instruction.Create(OpCodes.Conv_I4));
            c.Add(Instruction.Create(BinaryOpcode(op)));
        }

        private static OpCode BinaryOpcode(int op)
        {
            switch (op)
            {
                case 0: return OpCodes.Add;
                case 1: return OpCodes.Sub;
                case 2: return OpCodes.Mul;
                case 3: return OpCodes.And;
                case 4: return OpCodes.Or;
                case 5: return OpCodes.Xor;
                case 6: return OpCodes.Shl;
                case 7: return OpCodes.Shr;
                case 8: return OpCodes.Shr_Un;
                default: throw new InvalidOperationException($"unsupported ALU op {op}.");
            }
        }

        private static void EmitCompare(IList<Instruction> c, Local r, int op, bool is64, int x, int y)
        {
            if (is64)
            {
                LoadReg(c, r, x);
                LoadReg(c, r, y);
            }
            else
            {
                LoadReg32(c, r, x);
                LoadReg32(c, r, y);
            }

            switch (op)
            {
                case 0: c.Add(Instruction.Create(OpCodes.Ceq)); break;
                case 1:
                    c.Add(Instruction.Create(OpCodes.Ceq));
                    c.Add(Instruction.Create(OpCodes.Ldc_I4_0));
                    c.Add(Instruction.Create(OpCodes.Ceq));
                    break;
                case 2: c.Add(Instruction.Create(OpCodes.Clt)); break;
                case 3: c.Add(Instruction.Create(OpCodes.Clt_Un)); break;
                case 4:
                    c.Add(Instruction.Create(OpCodes.Cgt));
                    c.Add(Instruction.Create(OpCodes.Ldc_I4_0));
                    c.Add(Instruction.Create(OpCodes.Ceq));
                    break;
                case 5:
                    c.Add(Instruction.Create(OpCodes.Cgt_Un));
                    c.Add(Instruction.Create(OpCodes.Ldc_I4_0));
                    c.Add(Instruction.Create(OpCodes.Ceq));
                    break;
                case 6: c.Add(Instruction.Create(OpCodes.Cgt)); break;
                case 7: c.Add(Instruction.Create(OpCodes.Cgt_Un)); break;
                case 8:
                    c.Add(Instruction.Create(OpCodes.Clt));
                    c.Add(Instruction.Create(OpCodes.Ldc_I4_0));
                    c.Add(Instruction.Create(OpCodes.Ceq));
                    break;
                case 9:
                    c.Add(Instruction.Create(OpCodes.Clt_Un));
                    c.Add(Instruction.Create(OpCodes.Ldc_I4_0));
                    c.Add(Instruction.Create(OpCodes.Ceq));
                    break;
                default:
                    throw new InvalidOperationException($"unsupported compare op {op}.");
            }
        }

        private static (int, int) Sel39(int sel, int b, int c, int d)
        {
            switch (sel)
            {
                case 0: return (b, c);
                case 1: return (c, d);
                case 2: return (d, b);
                default: return (c, b);
            }
        }

        private static (int, int, int) Sel38(int sel, int b, int c, int d)
        {
            switch (sel)
            {
                case 0: return (b, c, d);
                case 1: return (c, d, b);
                case 2: return (d, b, c);
                default: return (c, b, d);
            }
        }

        private static (int, int) Sel42(int sel, int b, int c, int d)
        {
            switch (sel)
            {
                case 0: return (b, c);
                case 1: return (c, b);
                case 2: return (c, d);
                default: return (d, b);
            }
        }

        // ---- call sites (Class16 / Class17) ----------------------------------------------------------------

        private static void EmitCallSite(EmitContext ctx, int siteIndex)
        {
            var c = ctx.Body.Instructions;
            if (ctx.Program.CallSites == null || siteIndex < 0 || siteIndex >= ctx.Program.CallSites.Length)
                throw new InvalidOperationException($"bad call site index {siteIndex}.");
            var site = ctx.Program.CallSites[siteIndex];
            MethodDef wrapper;
            int argCount, objArgMask, returnKind;
            var isGenericTarget = site.TargetSlot >= 0;
            if (isGenericTarget)
            {
                if (ctx.Program.GenericTargets == null ||
                    !ctx.Program.GenericTargets.TryGetValue(site.TargetSlot, out var gt) || gt.Wrapper == null)
                    throw new InvalidOperationException($"generic call target slot {site.TargetSlot} not resolved.");
                wrapper = gt.Wrapper;
                argCount = gt.ArgCount;
                objArgMask = gt.ObjArgMask;
                returnKind = gt.ReturnKind;
            }
            else
            {
                var target = ctx.Program.Targets[site.Target];
                if (target.WrapperName == null)
                    throw new InvalidOperationException($"call target {site.Target} has no delegate.");
                wrapper = ctx.Module.GetTypes().SelectMany(t => t.Methods)
                    .FirstOrDefault(m => m.Name == target.WrapperName && m.IsStatic && m.HasBody);
                if (wrapper == null)
                    throw new InvalidOperationException($"wrapper {target.WrapperName} not found in module.");
                argCount = target.ArgCount;
                objArgMask = target.ObjArgMask;
                returnKind = target.ReturnKind;
            }

            if (wrapper.MethodSig.Params.Count != 1 + argCount)
                throw new InvalidOperationException($"wrapper {wrapper.Name} signature mismatch.");

            // Class17.method_3() (the object-argument mask) selects the delegate family: with a non-zero mask
            // the VM boxes every argument into a Struct7(long, object); with a zero mask it calls the plain
            // (object, long, ...) wrapper.
            var boxed = objArgMask != 0;
            MethodDef struct7Ctor = null;
            if (boxed && argCount > 0)
            {
                struct7Ctor = ResolveStruct7Ctor(ctx.Module);
                if (struct7Ctor == null)
                    throw new InvalidOperationException("Struct7(long, object) constructor not found.");
            }

            if (returnKind == 2)
                BeginStoreReg(c, ctx.R, site.Dest);
            else if (returnKind == 1)
            {
                c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
                EmitInt(c, site.Dest);
            }

            if (site.ObjSlot < 0)
                c.Add(Instruction.Create(OpCodes.Ldnull));
            else
            {
                c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
                EmitInt(c, site.ObjSlot);
                c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
            }

            for (var i = 0; i < argCount; i++)
            {
                var src = i < site.Args.Length ? site.Args[i] : 0;
                if (!boxed)
                {
                    LoadReg(c, ctx.R, src);
                    continue;
                }

                if ((objArgMask & (1 << i)) != 0)
                {
                    c.Add(Instruction.Create(OpCodes.Ldc_I8, 0L));
                    c.Add(Instruction.Create(OpCodes.Ldloc, ctx.Obj));
                    EmitInt(c, src);
                    c.Add(Instruction.Create(OpCodes.Ldelem_Ref));
                }
                else
                {
                    LoadReg(c, ctx.R, src);
                    c.Add(Instruction.Create(OpCodes.Ldnull));
                }

                c.Add(Instruction.Create(OpCodes.Newobj, struct7Ctor));
            }

            if (isGenericTarget && wrapper.HasGenericParameters && stubHasGenericParams(ctx))
            {
                var gargs = new TypeSig[wrapper.GenericParameters.Count];
                for (var gi = 0; gi < gargs.Length; gi++)
                    gargs[gi] = new GenericMVar(gi);
                c.Add(Instruction.Create(OpCodes.Call,
                    new MethodSpecUser(wrapper, new GenericInstMethodSig(gargs))));
            }
            else
            {
                c.Add(Instruction.Create(OpCodes.Call, wrapper));
            }

            if (returnKind == 2)
                c.Add(Instruction.Create(OpCodes.Stelem_I8));
            else if (returnKind == 1)
                c.Add(Instruction.Create(OpCodes.Stelem_Ref));
            else if (wrapper.MethodSig.RetType.ElementType != ElementType.Void)
                c.Add(Instruction.Create(OpCodes.Pop));
        }

        private static bool stubHasGenericParams(EmitContext ctx)
        {
            return ctx.GenericOwner;
        }

        private static MethodDef ResolveStruct7Ctor(ModuleDef module)
        {
            foreach (var type in module.GetTypes())
            {
                if (!type.IsValueType)
                    continue;
                var fields = type.Fields.Where(f => !f.IsStatic).ToArray();
                if (fields.Length != 2 || fields[0].FieldType.ElementType != ElementType.I8 ||
                    fields[1].FieldType.ElementType != ElementType.Object)
                    continue;
                var ctor = type.Methods.FirstOrDefault(m => m.IsConstructor && !m.IsStatic &&
                                                           m.MethodSig.Params.Count == 2 &&
                                                           m.MethodSig.Params[0].ElementType == ElementType.I8 &&
                                                           m.MethodSig.Params[1].ElementType == ElementType.Object);
                if (ctor != null)
                    return ctor;
            }

            return null;
        }
    }
}
