using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core.Helper;
using NETReactorSlayer.Core.Stages;
using Xunit;

namespace NETReactorSlayer.Tests
{
    public class ConstantPropagationTests
    {
        // if (arg) s = a; else s = b; return s;
        private static MethodDef TwoPaths(int a, int b)
        {
            var module = new ModuleDefUser("t");
            var int32 = module.CorLibTypes.Int32;
            var method = new MethodDefUser("M", MethodSig.CreateStatic(int32, int32),
                MethodAttributes.Static | MethodAttributes.Public);
            var body = method.Body = new CilBody();
            var s = body.Variables.Add(new Local(int32));
            var join = OpCodes.Ldloc.ToInstruction(s);
            var elseStart = OpCodes.Ldc_I4.ToInstruction(b);
            foreach (var instr in new[]
                     {
                         OpCodes.Ldarg_0.ToInstruction(), OpCodes.Brtrue.ToInstruction(elseStart),
                         OpCodes.Ldc_I4.ToInstruction(a), OpCodes.Stloc.ToInstruction(s), OpCodes.Br.ToInstruction(join),
                         elseStart, OpCodes.Stloc.ToInstruction(s),
                         join, OpCodes.Ret.ToInstruction()
                     })
                body.Instructions.Add(instr);
            return method;
        }

        private static Instruction ReturnedValue(MethodDef m) => m.Body.Instructions[m.Body.Instructions.Count - 2];

        [Fact]
        public void FoldsWhenAllPathsAgree()
        {
            var method = TwoPaths(5, 5);
            Assert.Equal(1, ConstantPropagation.InlineStateLocals(method));
            Assert.Equal(5, ReturnedValue(method).GetLdcI4Value());
        }

        [Fact]
        public void KeepsLoadWhenPathsDisagree()
        {
            var method = TwoPaths(5, 7);
            Assert.Equal(0, ConstantPropagation.InlineStateLocals(method));
            Assert.True(ReturnedValue(method).IsLdloc());
        }

        // NE dispatcher shape that broke unpackme: one stloc, reached by fallthrough with 10 and by a jump with 3.
        //   ldarg.0; brtrue PUSH3; ldc 10; STORE: stloc s; ldloc s; ret; PUSH3: ldc 3; br STORE
        [Fact]
        public void SingleAssignmentIgnoresStoreThatIsAJumpTarget()
        {
            var module = new ModuleDefUser("t");
            var int32 = module.CorLibTypes.Int32;
            var method = new MethodDefUser("M", MethodSig.CreateStatic(int32, int32),
                MethodAttributes.Static | MethodAttributes.Public);
            var body = method.Body = new CilBody();
            var s = body.Variables.Add(new Local(int32));
            var store = OpCodes.Stloc.ToInstruction(s);
            var push3 = OpCodes.Ldc_I4.ToInstruction(3);
            foreach (var instr in new[]
                     {
                         OpCodes.Ldarg_0.ToInstruction(), OpCodes.Brtrue.ToInstruction(push3),
                         OpCodes.Ldc_I4.ToInstruction(10), store, OpCodes.Ldloc.ToInstruction(s),
                         OpCodes.Ret.ToInstruction(), push3, OpCodes.Br.ToInstruction(store)
                     })
                body.Instructions.Add(instr);

            Assert.Equal(0, ConstantPropagation.InlineSingleAssignedInts(method));
            Assert.Equal(0, ConstantPropagation.InlineStateLocals(method));
        }

        [Fact]
        public void SingleAssignmentIgnoresMultiStoreLocals()
        {
            var method = TwoPaths(5, 5); // two stores: not "single assigned"
            Assert.Equal(0, ConstantPropagation.InlineSingleAssignedInts(method));
            Assert.True(method.Body.Instructions.Count(x => x.IsLdloc()) == 1);
        }

        // "base = seed; s = base*C1 - K; (each extra) s = base*C2 - K; switch ((base*C1 - s) ^ K)": the dispatcher
        // mask NET Reactor builds. A null seed stands for the opaque argument test.
        private static MethodDef FlattenedWithBase(int? seed, int store, int load, params Instruction[] extra)
        {
            var module = new ModuleDefUser("t");
            var int32 = module.CorLibTypes.Int32;
            var method = new MethodDefUser("M", MethodSig.CreateStatic(int32, int32),
                MethodAttributes.Static | MethodAttributes.Public);
            var body = method.Body = new CilBody();
            var @base = body.Variables.Add(new Local(int32));
            var state = body.Variables.Add(new Local(int32));
            var ret = OpCodes.Ldc_I4_0.ToInstruction();
            foreach (var instr in new[]
                     {
                         seed is { } value ? OpCodes.Ldc_I4.ToInstruction(value) : OpCodes.Ldarg_0.ToInstruction(),
                         OpCodes.Stloc.ToInstruction(@base),
                         OpCodes.Ldloc.ToInstruction(@base), OpCodes.Ldc_I4.ToInstruction(store),
                         OpCodes.Mul.ToInstruction(), OpCodes.Ldc_I4.ToInstruction(100), OpCodes.Sub.ToInstruction(),
                         OpCodes.Stloc.ToInstruction(state),
                         OpCodes.Ldloc.ToInstruction(@base), OpCodes.Ldc_I4.ToInstruction(load),
                         OpCodes.Mul.ToInstruction(), OpCodes.Ldloc.ToInstruction(state), OpCodes.Sub.ToInstruction(),
                         OpCodes.Ldc_I4.ToInstruction(100), OpCodes.Xor.ToInstruction(),
                         OpCodes.Switch.ToInstruction(new[] { ret })
                     }.Concat(extra).Concat(new[] { ret, OpCodes.Ret.ToInstruction() }))
                body.Instructions.Add(instr);
            return method;
        }

        private static int BaseLoads(MethodDef method) =>
            method.Body.Instructions.Count(x => x.IsLdloc() && x.GetLocal(method.Body.Variables).Index == 0);

        [Fact]
        public void NeutralizesCancellingMaskBase()
        {
            var method = FlattenedWithBase(null, 7, 7);
            Assert.Equal(2, ConstantPropagation.NeutralizeFlatteningBase(method));
            Assert.Equal(0, BaseLoads(method));
        }

        // NE 6.5 shares one base between several dispatchers, each with its own multiplier.
        [Fact]
        public void NeutralizesBaseSharedByDispatchersWithDifferentMultipliers()
        {
            var method = FlattenedWithBase(null, 7, 7);
            var other = FlattenedWithBase(null, 11, 11).Body.Instructions;
            var (@base, state) = (method.Body.Variables[0], method.Body.Variables[1]);
            for (var i = 2; i < 15; i++)
            {
                if (other[i].Operand is Local local)
                    other[i].Operand = local.Index == 0 ? @base : state;
                method.Body.Instructions.Insert(i + 14, other[i]);
            }

            method.Body.Instructions.Insert(29, OpCodes.Pop.ToInstruction());
            Assert.Equal(4, ConstantPropagation.NeutralizeFlatteningBase(method));
            Assert.Equal(0, BaseLoads(method));
        }

        // With a constant seed NE precomputes the first state from it, so 0 would enter at the wrong case.
        [Fact]
        public void LeavesConstantBaseToInlining()
        {
            var method = FlattenedWithBase(123, 7, 7);
            Assert.Equal(0, ConstantPropagation.NeutralizeFlatteningBase(method));
            Assert.Equal(2, ConstantPropagation.InlineSingleAssignedInts(method));
            Assert.Equal(123, method.Body.Instructions[2].GetLdcI4Value());
        }

        [Fact]
        public void LeavesMaskThatDoesNotCancelAlone()
        {
            var method = FlattenedWithBase(null, 7, 11); // stored with one multiplier, read with another
            Assert.Equal(0, ConstantPropagation.NeutralizeFlatteningBase(method));
            Assert.Equal(2, BaseLoads(method));

            method = FlattenedWithBase(null, 7, 7); // the state also gets an unmasked value
            method.Body.Instructions.Insert(8, OpCodes.Ldc_I4.ToInstruction(5));
            method.Body.Instructions.Insert(9, OpCodes.Stloc.ToInstruction(method.Body.Variables[1]));
            Assert.Equal(0, ConstantPropagation.NeutralizeFlatteningBase(method));
        }

        [Fact]
        public void IgnoresBaseWhenNoSwitch()
        {
            var method = FlattenedWithBase(null, 7, 7);
            method.Body.Instructions.Remove(method.Body.Instructions.First(x => x.OpCode.Code == Code.Switch));
            Assert.Equal(0, ConstantPropagation.NeutralizeFlatteningBase(method));
        }

        // VB "On Error": the filter tests a flag that is only set once the statement was reached.
        [Theory]
        [InlineData(false, 0)]
        [InlineData(true, 1)] // set in the prologue, before anything can throw
        public void FlagReadByHandlerIsOnlyConstantWhenSetInPrologue(bool prologue, int expected)
        {
            var module = new ModuleDefUser("t");
            var method = new MethodDefUser("M", MethodSig.CreateStatic(module.CorLibTypes.Void),
                MethodAttributes.Static | MethodAttributes.Public);
            var body = method.Body = new CilBody();
            var flag = body.Variables.Add(new Local(module.CorLibTypes.Int32));
            var ret = OpCodes.Ret.ToInstruction();
            var tryStart = OpCodes.Ldnull.ToInstruction();
            var handler = OpCodes.Pop.ToInstruction();
            var store = new[] { OpCodes.Ldc_I4_1.ToInstruction(), OpCodes.Stloc.ToInstruction(flag) };
            foreach (var instr in (prologue ? store : new Instruction[0])
                     .Concat(new[] { tryStart, OpCodes.Pop.ToInstruction() })
                     .Concat(prologue ? new Instruction[0] : store)
                     .Concat(new[]
                     {
                         OpCodes.Leave.ToInstruction(ret), handler, OpCodes.Ldloc.ToInstruction(flag),
                         OpCodes.Pop.ToInstruction(), OpCodes.Leave.ToInstruction(ret), ret
                     }))
                body.Instructions.Add(instr);
            body.ExceptionHandlers.Add(new ExceptionHandler(ExceptionHandlerType.Catch)
            {
                TryStart = tryStart, TryEnd = handler, HandlerStart = handler, HandlerEnd = ret,
                CatchType = module.CorLibTypes.Object.TypeDefOrRef
            });
            Assert.Equal(expected, ConstantPropagation.InlineSingleAssignedInts(method));
        }

        // The holder is named "<Module>{guid}" and may have only a few fields; other small classes don't count.
        [Theory]
        [InlineData("<Module>{5ab35d5f-a03a-42c6-b6de-6e4091097de5}", 3, true)]
        [InlineData("Settings", 3, false)]
        [InlineData("Settings", 100, true)]
        public void RecognisesArithmeticFieldHolder(string name, int fieldCount, bool expected)
        {
            var module = new ModuleDefUser("t");
            var type = new TypeDefUser("", name, module.CorLibTypes.Object.TypeDefOrRef) { IsSealed = true };
            for (var i = 0; i < fieldCount; i++)
                type.Fields.Add(new FieldDefUser("f" + i, new FieldSig(module.CorLibTypes.Int32), FieldAttributes.Assembly));
            Assert.Equal(expected, ControlFlowDeobfuscator.IsArithmeticFieldHolder(type));
        }
    }
}
