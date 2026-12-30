using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core.Helper;
using Xunit;

namespace NETReactorSlayer.Tests
{
    public class AddressStateNormalizerTests
    {
        private static TypeDef AddType(ModuleDef module)
        {
            var type = new TypeDefUser("Ns", "T", module.CorLibTypes.Object.TypeDefOrRef);
            module.Types.Add(type);
            return type;
        }

        private static MethodDef AddMethod(ModuleDef module, TypeDef type, string name, MethodSig sig,
            params Instruction[] instructions)
        {
            var method = new MethodDefUser(name, sig, MethodAttributes.Static | MethodAttributes.Public);
            type.Methods.Add(method);
            method.Body = new CilBody();
            foreach (var instr in instructions)
                method.Body.Instructions.Add(instr);
            return method;
        }

        private static MethodDef AddVoidMethod(ModuleDef module, TypeDef type, string name,
            params Instruction[] instructions) =>
            AddMethod(module, type, name, MethodSig.CreateStatic(module.CorLibTypes.Void), instructions);

        /// <summary>
        /// NET Reactor 6.x flattened shape, copied from AcmiViewer.App::Main: the dispatcher state lives behind
        /// a stack address, the case blocks jump to a "br" trampoline, and the dispatcher's default target loops
        /// back to the trampoline.
        ///   prologue: call Callee1
        ///   init:     ldloca s; ldc.i4 1; stind.i4; br T1
        ///   T1/T2:    br DISPATCH          (trampolines)
        ///   DISPATCH: ldloca s; ldind.u4; switch (EXIT, C1, C2, C3); br T2
        ///   C1/C2/C3: call; ldloca s; ldc.i4 K; stind.i4; br T1
        ///   EXIT:     ret
        /// </summary>
        private static (MethodDef method, MethodDef[] callees) Flattened()
        {
            var module = new ModuleDefUser("t");
            var type = AddType(module);

            var callee1 = AddVoidMethod(module, type, "Callee1", OpCodes.Ret.ToInstruction());
            var callee2 = AddVoidMethod(module, type, "Callee2", OpCodes.Ret.ToInstruction());
            var callee3 = AddVoidMethod(module, type, "Callee3", OpCodes.Ret.ToInstruction());

            var method = new MethodDefUser("Flattened",
                MethodSig.CreateStatic(module.CorLibTypes.Void),
                MethodAttributes.Static | MethodAttributes.Public);
            type.Methods.Add(method);
            var body = method.Body = new CilBody();
            var state = body.Variables.Add(new Local(module.CorLibTypes.UInt32));

            var t1 = new Instruction(OpCodes.Br);
            var t2 = new Instruction(OpCodes.Br);
            var exit = OpCodes.Ret.ToInstruction();
            var dispatch = OpCodes.Ldloca.ToInstruction(state);
            var load = OpCodes.Ldind_U4.ToInstruction();
            var after = OpCodes.Br.ToInstruction(t2);
            var c1 = OpCodes.Call.ToInstruction(callee2);
            var c2 = OpCodes.Call.ToInstruction(callee3);
            var c3 = OpCodes.Call.ToInstruction(callee1);
            var dispatchSwitch = new Instruction(OpCodes.Switch, new Instruction[] { exit, c1, c2, c3 });
            t1.Operand = dispatch;
            t2.Operand = dispatch;

            var instructions = new[]
            {
                OpCodes.Call.ToInstruction(callee1), // "init" call that must survive
                OpCodes.Ldloca.ToInstruction(state),
                OpCodes.Ldc_I4.ToInstruction(1),
                OpCodes.Stind_I4.ToInstruction(),
                OpCodes.Br.ToInstruction(t1),
                t1,
                t2,
                dispatch,
                load,
                dispatchSwitch,
                after,
                c1,
                OpCodes.Ldloca.ToInstruction(state),
                OpCodes.Ldc_I4.ToInstruction(2),
                OpCodes.Stind_I4.ToInstruction(),
                OpCodes.Br.ToInstruction(t1),
                c2,
                OpCodes.Ldloca.ToInstruction(state),
                OpCodes.Ldc_I4.ToInstruction(3),
                OpCodes.Stind_I4.ToInstruction(),
                OpCodes.Br.ToInstruction(t1),
                c3,
                OpCodes.Ldloca.ToInstruction(state),
                OpCodes.Ldc_I4.ToInstruction(0),
                OpCodes.Stind_I4.ToInstruction(),
                OpCodes.Br.ToInstruction(t1),
                exit
            };
            foreach (var instr in instructions)
                body.Instructions.Add(instr);

            return (method, new[] { callee1, callee2, callee3 });
        }

        [Fact]
        public void NormalizesAddressTakenStateShapes()
        {
            var (method, _) = Flattened();
            // 4 assignments (init + 3 case blocks) and 1 dereference.
            Assert.Equal(5, AddressStateNormalizer.Normalize(method));
            Assert.DoesNotContain(method.Body.Instructions, x => x.OpCode.Code is Code.Ldloca or Code.Ldloca_S);
            Assert.DoesNotContain(method.Body.Instructions,
                x => x.OpCode.Code is Code.Ldind_U4 or Code.Ldind_I4 or Code.Stind_I4);
            Assert.Contains(method.Body.Instructions, x => x.OpCode.Code == Code.Switch);
        }

        [Fact]
        public void CflowLoopRemovesTheDispatcher()
        {
            var (method, callees) = Flattened();
            var before = method.Body.Instructions.Count;
            AddressStateNormalizer.Normalize(method);
            var rounds = SimpleDeobfuscator.DeobfuscateCflowLoop(method);

            Assert.True(rounds > 0);
            Assert.DoesNotContain(method.Body.Instructions, x => x.OpCode.Code == Code.Switch);
            Assert.True(method.Body.Instructions.Count < before,
                $"expected the body to shrink, {before} -> {method.Body.Instructions.Count}");

            // The work the dispatcher ordered must still be done, in order.
            var called = method.Body.Instructions.Where(x => x.OpCode.Code == Code.Call)
                .Select(x => x.Operand).OfType<MethodDef>().ToList();
            Assert.Equal(4, called.Count);
            Assert.Equal(callees.Concat(new[] { callees[0] }).ToList(), called);
            Assert.Equal(Code.Ret, method.Body.Instructions[method.Body.Instructions.Count - 1].OpCode.Code);
        }

        // The single most important guard: if the address is passed to a call the local escapes and the
        // rewrite would change what the callee sees.
        [Fact]
        public void LeavesLocalUntouchedWhenTheAddressEscapesToACall()
        {
            var module = new ModuleDefUser("t");
            var type = AddType(module);
            var callee = AddMethod(module, type, "Escapes",
                MethodSig.CreateStatic(module.CorLibTypes.Void, new ByRefSig(module.CorLibTypes.Int32)),
                OpCodes.Ret.ToInstruction());

            var method = new MethodDefUser("M", MethodSig.CreateStatic(module.CorLibTypes.Void),
                MethodAttributes.Static | MethodAttributes.Public);
            type.Methods.Add(method);
            var body = method.Body = new CilBody();
            var state = body.Variables.Add(new Local(module.CorLibTypes.UInt32));
            foreach (var instr in new[]
                     {
                         OpCodes.Ldloca.ToInstruction(state), OpCodes.Call.ToInstruction(callee),
                         OpCodes.Ldloca.ToInstruction(state), OpCodes.Ldc_I4.ToInstruction(1),
                         OpCodes.Stind_I4.ToInstruction(), OpCodes.Ldloc.ToInstruction(state),
                         OpCodes.Ret.ToInstruction()
                     })
                body.Instructions.Add(instr);

            var snapshot = method.Body.Instructions.Select(x => (x.OpCode, x.Operand)).ToList();
            Assert.Equal(0, AddressStateNormalizer.Normalize(method));
            Assert.Equal(snapshot, method.Body.Instructions.Select(x => (x.OpCode, x.Operand)).ToList());
        }

        [Fact]
        public void IgnoresSixtyFourBitState()
        {
            var module = new ModuleDefUser("t");
            var type = AddType(module);
            var method = new MethodDefUser("M", MethodSig.CreateStatic(module.CorLibTypes.Void),
                MethodAttributes.Static | MethodAttributes.Public);
            type.Methods.Add(method);
            var body = method.Body = new CilBody();
            var state = body.Variables.Add(new Local(module.CorLibTypes.Int64));
            foreach (var instr in new[]
                     {
                         OpCodes.Ldloca.ToInstruction(state), OpCodes.Ldc_I4.ToInstruction(1),
                         OpCodes.Conv_I8.ToInstruction(), OpCodes.Stind_I8.ToInstruction(),
                         OpCodes.Ret.ToInstruction()
                     })
                body.Instructions.Add(instr);

            Assert.Equal(0, AddressStateNormalizer.Normalize(method));
            Assert.Contains(method.Body.Instructions, x => x.OpCode.Code == Code.Stind_I8);
        }

        // A folded-away instruction that is separately reachable (branch target or handler boundary) must not be
        // removed from under that reference.
        [Fact]
        public void KeepsShapeWhoseStoreIsAJumpTarget()
        {
            var module = new ModuleDefUser("t");
            var type = AddType(module);
            var method = new MethodDefUser("M", MethodSig.CreateStatic(module.CorLibTypes.Void),
                MethodAttributes.Static | MethodAttributes.Public);
            type.Methods.Add(method);
            var body = method.Body = new CilBody();
            var state = body.Variables.Add(new Local(module.CorLibTypes.UInt32));
            var store = OpCodes.Stind_I4.ToInstruction();
            foreach (var instr in new[]
                     {
                         OpCodes.Ldloca.ToInstruction(state), OpCodes.Ldc_I4.ToInstruction(1), store,
                         OpCodes.Br.ToInstruction(store),
                         OpCodes.Ret.ToInstruction()
                     })
                body.Instructions.Add(instr);

            Assert.Equal(0, AddressStateNormalizer.Normalize(method));
            Assert.Equal(5, method.Body.Instructions.Count);
            Assert.Contains(method.Body.Instructions, x => x.OpCode.Code == Code.Ldloca);
        }

        // NE 6.5 keeps the state in a UInt32 field of a dummy struct local.
        [Theory]
        [InlineData(false, 3)]
        [InlineData(true, 0)] // the whole struct is read somewhere: leave it alone
        public void StructFieldStateBecomesPlainLocal(bool escapes, int expected)
        {
            var module = new ModuleDefUser("t");
            var type = new TypeDefUser("Ns", "S", module.CorLibTypes.GetTypeRef("System", "ValueType"));
            var field = new FieldDefUser("f", new FieldSig(module.CorLibTypes.UInt32), FieldAttributes.Public);
            type.Fields.Add(field);
            module.Types.Add(type);
            var method = new MethodDefUser("M", MethodSig.CreateStatic(module.CorLibTypes.Void, module.CorLibTypes.Int32),
                MethodAttributes.Static | MethodAttributes.Public);
            module.GlobalType.Methods.Add(method);
            var body = method.Body = new CilBody();
            var state = body.Variables.Add(new Local(new ValueTypeSig(type)));
            var ret = OpCodes.Ret.ToInstruction();
            var store = OpCodes.Ldloca.ToInstruction(state);
            var dispatch = OpCodes.Ldloca.ToInstruction(state);
            foreach (var instr in new[]
                     {
                         OpCodes.Ldloca.ToInstruction(state), OpCodes.Initobj.ToInstruction(type),
                         store, OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldc_I4_5.ToInstruction(),
                         OpCodes.Xor.ToInstruction(), OpCodes.Stfld.ToInstruction(field),
                         dispatch, OpCodes.Ldfld.ToInstruction(field), OpCodes.Switch.ToInstruction(new[] { ret, store }),
                         OpCodes.Br.ToInstruction(dispatch), ret
                     })
                body.Instructions.Add(instr);
            if (escapes)
            {
                body.Instructions.Insert(0, OpCodes.Ldloc.ToInstruction(state));
                body.Instructions.Insert(1, OpCodes.Pop.ToInstruction());
            }

            Assert.Equal(expected, AddressStateNormalizer.Normalize(method));
            if (escapes)
                return;

            Assert.Equal(new[]
                {
                    Code.Ldc_I4_0, Code.Stloc, Code.Ldarg_0, Code.Ldc_I4_5, Code.Xor, Code.Stloc, Code.Ldloc,
                    Code.Switch, Code.Br, Code.Ret
                }, body.Instructions.Select(x => x.OpCode.Code));
            // Jump targets stay valid: they pointed at the ldloca that starts each group.
            Assert.Same(body.Instructions[2], ((Instruction[])body.Instructions[7].Operand)[1]);
            Assert.Same(body.Instructions[6], body.Instructions[8].Operand);
        }
    }
}
