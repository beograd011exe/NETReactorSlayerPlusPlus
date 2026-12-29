using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core.Stages;
using NETReactorSlayer.Core.Virtualization;
using Xunit;

namespace NETReactorSlayer.Tests
{
    /// <summary>Builds of the stack VM that shuffle their opcode numbers, and the stages around it.</summary>
    public class ShuffledVmTests
    {
        private static MethodDef NewMethod(ModuleDef module, params TypeSig[] parameters)
        {
            var type = new TypeDefUser("Ns", "T", module.CorLibTypes.Object.TypeDefOrRef);
            module.Types.Add(type);
            var method = new MethodDefUser("M", MethodSig.CreateStatic(module.CorLibTypes.Int32, parameters),
                MethodAttributes.Static | MethodAttributes.Public) { Body = new CilBody() };
            type.Methods.Add(method);
            method.Parameters.UpdateParameterTypes();
            return method;
        }

        private static (ModuleDefMD module, MethodDef method) NewLoadedMethod()
        {
            var user = new ModuleDefUser("t.dll");
            new AssemblyDefUser("t").Modules.Add(user);
            var body = NewMethod(user).Body.Instructions;
            body.Add(OpCodes.Ldc_I4_0.ToInstruction());
            body.Add(OpCodes.Ret.ToInstruction());
            var stream = new System.IO.MemoryStream();
            user.Write(stream);
            var module = ModuleDefMD.Load(stream.ToArray());
            return (module, module.Find("Ns.T", false).FindMethod("M"));
        }

        // ldc.i4 -8; ldc.i4 1; shr.un; ldc.i4 5; bgt.un 6; (ldc.i4 0; ret) (ldc.i4 1; ret) with made up numbers
        private static byte[] Program(byte? flag)
        {
            var code = new List<byte>();
            void Op(byte op, int? operand = null)
            {
                code.Add(op);
                if (operand != null)
                    code.AddRange(VmModuleBuilder.Encode(operand.Value));
            }

            Op(3, -8);
            Op(3, 1);
            Op(90);
            Op(3, 5);
            Op(7, 7);
            Op(3, 0);
            Op(41);
            Op(3, 1);
            Op(41);
            var data = new VmModuleBuilder().Opcode(3, 1).Opcode(90, 0).Opcode(7, 1).Opcode(41, 0)
                .Method(0x06000001, new int[0], 9, code.ToArray()).Build();
            return flag == null ? data : new[] { flag.Value }.Concat(data).ToArray();
        }

        private static readonly Dictionary<byte, VmSemantic> Map = new()
        {
            [3] = new VmSemantic(166), // ldc.i4
            [90] = new VmSemantic(OpCodes.Shr_Un), // canonical 90 is callvirt: the numbers must not leak through
            [7] = new VmSemantic(OpCodes.Bgt_Un),
            [41] = new VmSemantic(41) // ret
        };

        [Fact]
        public void LeadingFlagByteMarksShuffledBuilds()
        {
            var canonical = new VmModuleBuilder().Opcode(166, 1).Opcode(41, 0)
                .Method(0x06000001, new int[0], 2, new byte[] { 166, 5, 41 }).Build();
            Assert.True(VmModule.TryParse(canonical, out var plain, out _));
            Assert.False(plain.ShuffledOpcodes);
            Assert.True(VmModule.TryParse(Program(0), out var shuffled, out _));
            Assert.True(shuffled.ShuffledOpcodes);
            Assert.Equal(9, Assert.Single(shuffled.Methods).Instructions.Count);
            Assert.False(VmModule.TryParse(Program(2), out _, out _));
        }

        // Some builds shuffle without saying so. Opcode 3 is stelem, which never carries an operand.
        [Fact]
        public void OperandKindsThatContradictTheCanonicalOpcodesMarkShuffledBuilds()
        {
            Assert.True(VmModule.TryParse(Program(null), out var vm, out _));
            Assert.True(vm.ShuffledOpcodes);
        }

        [Fact]
        public void SlotArrayIsFoundWhenTheIndexIsNotKeptInALocal()
        {
            var module = new ModuleDefUser("t");
            var stack = new FieldDefUser("stack", new FieldSig(module.CorLibTypes.Object));
            var slots = new FieldDefUser("slots", new FieldSig(module.CorLibTypes.Object));
            var operand = new FieldDefUser("operand", new FieldSig(module.CorLibTypes.Object));
            var value = new Local(module.CorLibTypes.Object);

            // value = this.slots[(int)this.operand]; this.stack.Push(value)
            var code = new List<Instruction>
            {
                OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldfld.ToInstruction(slots),
                OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldfld.ToInstruction(operand),
                OpCodes.Unbox_Any.ToInstruction(module.CorLibTypes.Int32.TypeDefOrRef),
                OpCodes.Ldelem_Ref.ToInstruction(), OpCodes.Stloc.ToInstruction(value),
                OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldfld.ToInstruction(stack),
                OpCodes.Ldloc.ToInstruction(value), OpCodes.Ret.ToInstruction()
            };
            Assert.Same(slots, VmOpcodeMapper.IndexedField(code));

            // this.stack.Push(this.slots[(int)this.operand])
            code = new List<Instruction> { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldfld.ToInstruction(stack) }
                .Concat(code.Take(6)).ToList();
            Assert.Same(slots, VmOpcodeMapper.IndexedField(code));
        }

        [Fact]
        public void RemappedMethodTranslatesAndRunsWithUnsignedSemantics()
        {
            var (module, method) = NewLoadedMethod();
            Assert.True(VmModule.TryParse(Program(0), out var vm, out _));
            vm.Remap(Map);

            method.Body = new VmDevirtualizer(module, vm).Translate(0, method);

            Assert.Contains(method.Body.Instructions, x => x.OpCode.Code == Code.Shr_Un);
            // 0xFFFFFFF8 >> 1 is a big positive number; a signed shift would give -4.
            Assert.Equal(1, new IlEmulator(module).Interpret(method, null));
        }

        [Fact]
        public void UnidentifiedOpcodeIsRejectedInsteadOfGuessed()
        {
            var (module, method) = NewLoadedMethod();
            Assert.True(VmModule.TryParse(Program(0), out var vm, out _));
            vm.Remap(Map.Where(x => x.Key != 90).ToDictionary(x => x.Key, x => x.Value));

            Assert.Throws<VirtualizationException>(() =>
                new VmDevirtualizer(module, vm).Translate(0, method));
        }

        [Fact]
        public void BoxSemanticCarriesTheTypeOperandIntoTheBody()
        {
            var (module, method) = NewLoadedMethod();
            method.MethodSig = MethodSig.CreateStatic(module.CorLibTypes.Object);
            method.Parameters.UpdateParameterTypes();
            var token = module.Find("Ns.T", false).MDToken.ToInt32();
            var code = new List<byte>();
            code.Add(3);
            code.AddRange(VmModuleBuilder.Encode(5));
            code.Add(7);
            code.AddRange(VmModuleBuilder.Encode(token));
            code.Add(41);
            var data = new VmModuleBuilder().Opcode(3, 1).Opcode(7, 1).Opcode(41, 0)
                .Method(0x06000001, new int[0], 3, code.ToArray()).Build();
            Assert.True(VmModule.TryParse(new[] { (byte)0 }.Concat(data).ToArray(), out var vm, out _));
            vm.Remap(new Dictionary<byte, VmSemantic>
            {
                [3] = new VmSemantic(166),
                [7] = new VmSemantic(OpCodes.Box),
                [41] = new VmSemantic(41)
            });

            method.Body = new VmDevirtualizer(module, vm).Translate(0, method);

            Assert.Contains(method.Body.Instructions, x => x.OpCode.Code == Code.Box &&
                                                          x.Operand is ITypeDefOrRef type &&
                                                          type.FullName == "Ns.T");
            Assert.Equal(5, new IlEmulator(module).Interpret(method, null));
        }

        [Fact]
        public void InlinedCallIsStillReachedByABranchToTheOldCall()
        {
            var module = new ModuleDefUser("t");
            var method = NewMethod(module);
            var call = OpCodes.Call.ToInstruction(method);
            var code = method.Body.Instructions;
            code.Add(OpCodes.Br.ToInstruction(call));
            code.Add(OpCodes.Ret.ToInstruction());
            code.Add(call);
            code.Add(OpCodes.Ret.ToInstruction());

            var last = MethodInliner.ReplaceCall(code, 2, new[] { OpCodes.Ldc_I4_5.ToInstruction() });

            Assert.Equal(3, last);
            Assert.Equal(5, new IlEmulator(module).Interpret(method, null));
        }
    }
}
