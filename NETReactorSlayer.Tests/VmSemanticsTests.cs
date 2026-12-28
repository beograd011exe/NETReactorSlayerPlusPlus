using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core.Helper;
using NETReactorSlayer.Core.Virtualization;
using NETReactorSlayer.Core.Virtualization.RegVm;
using Xunit;

namespace NETReactorSlayer.Tests
{
    /// <summary>What the stack VM's canonical opcodes mean, checked on the IL they are translated to.</summary>
    public class VmSemanticsTests
    {
        private const int DateTimeField = 0; // index of Holder's fields below
        private const int StringField = 1;

        /// <summary>A module with a stub to fill, a static class with a DateTime and a String field, and their type refs.</summary>
        private static (ModuleDefMD Module, MethodDef Stub, TypeDef Holder) NewModule(Func<ICorLibTypes, MethodSig> signature)
        {
            var user = new ModuleDefUser("t.dll") { RuntimeVersion = "v4.0.30319" };
            new AssemblyDefUser("t").Modules.Add(user);
            var corlib = user.CorLibTypes;
            var holder = new TypeDefUser("Ns", "Holder", corlib.Object.TypeDefOrRef);
            user.Types.Add(holder);
            var dateTime = new ValueTypeSig(corlib.GetTypeRef("System", "DateTime"));
            holder.Fields.Add(new FieldDefUser("Date", new FieldSig(dateTime), FieldAttributes.Public | FieldAttributes.Static));
            holder.Fields.Add(new FieldDefUser("Text", new FieldSig(corlib.String), FieldAttributes.Public | FieldAttributes.Static));
            var stub = new MethodDefUser("M", signature(corlib), MethodAttributes.Static | MethodAttributes.Public)
                { Body = new CilBody() };
            holder.Methods.Add(stub);
            var body = stub.Body.Instructions;
            // Keeps member and type references alive that the bytecode below refers to by token.
            body.Add(OpCodes.Ldtoken.ToInstruction(corlib.GetTypeRef("System", "Uri")));
            body.Add(OpCodes.Pop.ToInstruction());
            body.Add(OpCodes.Ldsflda.ToInstruction(holder.Fields[DateTimeField]));
            body.Add(OpCodes.Call.ToInstruction(new MemberRefUser(user, "get_Ticks",
                MethodSig.CreateInstance(corlib.Int64), dateTime.TypeDefOrRef)));
            body.Add(OpCodes.Pop.ToInstruction());
            body.Add(OpCodes.Ldnull.ToInstruction());
            body.Add(OpCodes.Callvirt.ToInstruction(new MemberRefUser(user, "ToString",
                MethodSig.CreateInstance(corlib.String), corlib.Object.TypeDefOrRef)));
            body.Add(OpCodes.Pop.ToInstruction());
            body.Add(OpCodes.Ldnull.ToInstruction());
            body.Add(OpCodes.Throw.ToInstruction());

            var stream = new System.IO.MemoryStream();
            user.Write(stream);
            var module = ModuleDefMD.Load(stream.ToArray(), new ModuleCreationOptions(ModuleDef.CreateModuleContext()));
            var type = module.Find("Ns.Holder", false);
            return (module, type.FindMethod("M"), type);
        }

        private static int TypeToken(ModuleDefMD module, string name) =>
            module.GetTypeRefs().First(x => x.FullName == name).MDToken.ToInt32();

        private static int MemberToken(ModuleDefMD module, string name) =>
            module.GetMemberRefs().First(x => x.Name == name).MDToken.ToInt32();

        private static VmModule Vm(int[] locals, VmExceptionHandler[] handlers, params (byte Op, object Operand)[] code)
        {
            var method = new VmMethod { Locals = locals, Handlers = handlers.ToList() };
            foreach (var (op, operand) in code)
                method.Instructions.Add(new VmInstruction { Index = method.Instructions.Count, Op = op, Operand = operand });
            var vm = new VmModule();
            vm.Methods.Add(method);
            return vm;
        }

        private static CilBody Translate(ModuleDefMD module, MethodDef stub, VmModule vm) =>
            stub.Body = new VmDevirtualizer(module, vm).Translate(0, stub);

        private static object Run(int[] locals, params (byte Op, object Operand)[] code)
        {
            var (module, stub, _) = NewModule(x => MethodSig.CreateStatic(x.Int32));
            Translate(module, stub, Vm(locals, Array.Empty<VmExceptionHandler>(), code));
            return new IlEmulator(module).Interpret(stub, null);
        }

        [Fact]
        public void EveryPlainCilInstructionHasExactlyOneOpcode()
        {
            var opCodes = Enumerable.Range(0, 176).Select(x => VmOps.Direct((byte)x)).Where(x => x != null).ToList();
            Assert.Equal(opCodes.Count, opCodes.Distinct().Count());

            var all = typeof(OpCodes).GetFields().Select(x => x.GetValue(null)).OfType<OpCode>().ToList();
            foreach (var prefix in new[] { "conv.", "ldind." })
                Assert.Equal(all.Where(x => x.Name.StartsWith(prefix)).Select(x => x.Name).OrderBy(x => x),
                    opCodes.Where(x => x.Name.StartsWith(prefix)).Select(x => x.Name).OrderBy(x => x));
            foreach (var code in new[]
                     {
                         Code.Beq, Code.Bge, Code.Bgt, Code.Ble, Code.Blt, Code.Bne_Un, Code.Bge_Un, Code.Bgt_Un,
                         Code.Ble_Un, Code.Blt_Un, Code.Ceq, Code.Cgt, Code.Cgt_Un, Code.Clt, Code.Clt_Un
                     })
                Assert.Contains(opCodes, x => x.Code == code);
        }

        [Theory]
        // op, left, right, taken - op104 used to become bgt, op144 bne.un, op135 left a value on the stack
        [InlineData(104, 3, 3, 1)]
        [InlineData(104, 4, 3, 0)]
        [InlineData(104, -1, 3, 1)]
        [InlineData(144, 1, 3, 0)]
        [InlineData(144, -1, 3, 1)]
        [InlineData(135, 1, 3, 1)]
        [InlineData(135, -1, 3, 0)]
        [InlineData(23, -1, 3, 0)]
        [InlineData(45, -1, 3, 1)]
        public void BranchesCompareLikeTheInterpreter(byte op, int left, int right, int taken) =>
            Assert.Equal(taken, Run(Array.Empty<int>(),
                (166, left), (166, right), (op, 5), (166, 0), (41, null), (166, 1), (41, null)));

        [Theory]
        [InlineData(156, -1, 3, 0)] // cgt pushes a flag, it does not branch
        [InlineData(50, -1, 3, 1)] // cgt.un
        [InlineData(32, -1, 3, 0)] // clt.un
        [InlineData(125, -8, 1, 0x7FFFFFFC)] // shr.un
        [InlineData(99, -2, 2, 0x7FFFFFFF)] // div.un
        public void OperatorsKeepTheirSignedness(byte op, int left, int right, int expected) =>
            Assert.Equal(expected, Run(Array.Empty<int>(), (166, left), (166, right), (op, null), (41, null)));

        [Theory]
        [InlineData(140, 0x1FF, 0xFF)] // conv.u1 truncates; it used to throw as conv.ovf.u1
        [InlineData(138, 0x1FF, -1)] // conv.i1
        [InlineData(56, 0x12345, 0x2345)] // conv.u2
        [InlineData(127, 0x18000, -32768)] // conv.i2
        public void ConversionsTruncate(byte op, int value, int expected) =>
            Assert.Equal(expected, Run(Array.Empty<int>(), (166, value), (op, null), (41, null)));

        [Fact]
        public void LoadThroughReferenceIsNotAConversion()
        {
            var (module, stub, _) = NewModule(x => MethodSig.CreateStatic(x.Int32, new ByRefSig(x.Int32)));
            var body = Translate(module, stub, Vm(Array.Empty<int>(), Array.Empty<VmExceptionHandler>(),
                (11, 0), (147, null), (41, null)));
            Assert.Equal(new[] { Code.Ldarg, Code.Ldind_I4, Code.Ret }, body.Instructions.Select(x => x.OpCode.Code));
        }

        [Fact]
        public void StructSlotGetsItsTypeInsteadOfBeingBoxed()
        {
            var (module, stub, holder) = NewModule(x => MethodSig.CreateStatic(x.Int64));
            var field = holder.Fields[DateTimeField].MDToken.ToInt32();
            // V_0 = Holder.Date; V_0 = Holder.Date; V_1 = V_0; return V_1.get_Ticks()   (both slots declared as object)
            var body = Translate(module, stub, Vm(new[] { 0, 0 }, Array.Empty<VmExceptionHandler>(),
                (126, field), (10, 0), (126, field), (10, 0), (37, 0), (10, 1), (152, 1),
                (117, MemberToken(module, "get_Ticks")), (41, null)));

            Assert.All(body.Variables, x => Assert.Equal("System.DateTime", x.Type.FullName));
            Assert.DoesNotContain(body.Instructions, x => x.OpCode.Code == Code.Box);
        }

        [Fact]
        public void HandlerStartsWithTheExceptionNotWithLeftovers()
        {
            var (module, stub, _) = NewModule(x => MethodSig.CreateStatic(x.Int32));
            var handler = new VmExceptionHandler
            {
                TryStart = 0, TryEnd = 2, HandlerStart = 3, HandlerEnd = 4, Kind = 0,
                Extra = TypeToken(module, "System.Uri")
            };
            var body = Translate(module, stub, Vm(new[] { 0 }, new[] { handler },
                (166, 5), (89, null), (158, 5), (10, 0), (158, 5), (166, 1), (41, null)));

            Assert.Equal("System.Uri", Assert.Single(body.Variables).Type.FullName);
            Assert.DoesNotContain(body.Instructions, x => x.OpCode.Code == Code.Box);
        }

        [Fact]
        public void TypeTokenOnANopBecomesTheInstructionTheVmDropped()
        {
            var (module, stub, _) = NewModule(x => MethodSig.CreateStatic(x.String, x.Object));
            var toString = MemberToken(module, "ToString");
            var cast = Translate(module, stub, Vm(Array.Empty<int>(), Array.Empty<VmExceptionHandler>(),
                (11, 0), (124, TypeToken(module, "System.Uri")), (90, toString), (41, null)));
            Assert.Equal(Code.Castclass, cast.Instructions[1].OpCode.Code);

            var constrained = Translate(module, stub, Vm(new[] { 0 }, Array.Empty<VmExceptionHandler>(),
                (152, 0), (124, TypeToken(module, "System.DateTime")), (90, toString), (41, null)));
            Assert.Equal(Code.Constrained, constrained.Instructions[1].OpCode.Code);
            Assert.Equal("System.DateTime", Assert.Single(constrained.Variables).Type.FullName);

            var plain = Translate(module, stub, Vm(Array.Empty<int>(), Array.Empty<VmExceptionHandler>(),
                (11, 0), (16, null), (90, toString), (41, null)));
            Assert.Equal(Code.Nop, plain.Instructions[1].OpCode.Code);
        }

        [Fact]
        public void WhatCannotBeResolvedIsAnErrorNotAGuess()
        {
            var (module, stub, _) = NewModule(x => MethodSig.CreateStatic(x.Object));
            foreach (var code in new (byte, object)[] { (128, 0x00FFFFF0), (126, 0x04000999), (11, 7), (60, 0x01000999) })
                Assert.Throws<VirtualizationException>(() => Translate(module, stub,
                    Vm(Array.Empty<int>(), Array.Empty<VmExceptionHandler>(), code, (41, null))));
        }

        [Fact]
        public void MethodThatDoesNotFillItsDeclaredSizeIsRejected()
        {
            // one instruction declared, two present: the opcode table was misread
            var data = new VmModuleBuilder().Opcode(124, 0).Method(0x06000001, Array.Empty<int>(), 1, new byte[] { 124, 124 })
                .Build();
            Assert.False(VmModule.TryParse(data, out _, out var error));
            Assert.Contains("declared", error);
        }

        private static object Emulate(TypeSig result, params Instruction[] code)
        {
            var module = new ModuleDefUser("t");
            var type = new TypeDefUser("T");
            module.Types.Add(type);
            var method = new MethodDefUser("M", MethodSig.CreateStatic(result ?? module.CorLibTypes.Int64),
                MethodAttributes.Static) { Body = new CilBody() };
            type.Methods.Add(method);
            foreach (var instruction in code)
                method.Body.Instructions.Add(instruction);
            method.Body.Instructions.Add(OpCodes.Ret.ToInstruction());
            return new IlEmulator(module).Interpret(method, null);
        }

        [Fact]
        public void EmulatorShiftsAndChecksAtTheRightWidth()
        {
            Assert.Equal(1L << 40, Emulate(null, OpCodes.Ldc_I8.ToInstruction(1L), OpCodes.Ldc_I4.ToInstruction(40),
                OpCodes.Shl.ToInstruction()));
            Assert.Equal(-1L, Emulate(null, OpCodes.Ldc_I8.ToInstruction(long.MinValue), OpCodes.Ldc_I4.ToInstruction(63),
                OpCodes.Shr.ToInstruction()));
            Assert.Equal(0x7FFFFFFC, Emulate(null, OpCodes.Ldc_I4.ToInstruction(-8), OpCodes.Ldc_I4.ToInstruction(1),
                OpCodes.Shr_Un.ToInstruction()));
            Assert.Throws<OverflowException>(() => Emulate(null, OpCodes.Ldc_I4.ToInstruction(int.MaxValue),
                OpCodes.Ldc_I4.ToInstruction(1), OpCodes.Add_Ovf.ToInstruction()));
            Assert.Throws<EmulationException>(() => Emulate(null, OpCodes.Ldc_R8.ToInstruction(1.5),
                OpCodes.Ldc_R8.ToInstruction(1.5), OpCodes.Add.ToInstruction()));
        }

        [Theory]
        [InlineData(@"..\..\evil.dll", "evil.dll")]
        [InlineData("../../evil.dll", "evil.dll")]
        [InlineData(@"C:\Windows\evil.dll", "evil.dll")]
        [InlineData("..", "_")]
        [InlineData("Good.Name.dll", "Good.Name.dll")]
        public void DumpedAssemblyStaysInItsDirectory(string name, string expected) =>
            Assert.Equal(expected, DeobUtils.SafeFileName(name));

        [Fact]
        public void JumpOutOfATryBecomesLeaveAndReturnIsRejected()
        {
            var outside = OpCodes.Ret.ToInstruction();
            var body = new CilBody();
            foreach (var x in new[]
                     {
                         OpCodes.Nop.ToInstruction(), OpCodes.Br.ToInstruction(outside),
                         OpCodes.Pop.ToInstruction(), OpCodes.Leave.ToInstruction(outside), outside
                     })
                body.Instructions.Add(x);
            body.ExceptionHandlers.Add(new ExceptionHandler(ExceptionHandlerType.Catch)
            {
                TryStart = body.Instructions[0], TryEnd = body.Instructions[2], HandlerStart = body.Instructions[2],
                HandlerEnd = outside
            });

            RegVmTranslator.LeaveProtectedRegions(body);
            Assert.Equal(Code.Leave, body.Instructions[1].OpCode.Code);

            body.Instructions[1].OpCode = OpCodes.Ret;
            Assert.Throws<InvalidOperationException>(() => RegVmTranslator.LeaveProtectedRegions(body));
        }
    }
}
