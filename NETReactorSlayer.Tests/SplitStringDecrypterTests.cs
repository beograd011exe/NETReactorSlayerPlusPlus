using System;
using System.IO;
using System.Linq;
using System.Text;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core;
using NETReactorSlayer.Core.Stages;
using Xunit;

namespace NETReactorSlayer.Tests
{
    public class SplitStringDecrypterTests
    {
        private const uint Magic = 0x9E3779B9;

        // NE 6.5: "string X(int)" only opens the resource. The key/IV are built in "void (Stream, int)" and the
        // cipher loop sits in "void (byte[], byte[], byte[])", so --static-only found no string decrypter.
        [Fact]
        public void DecrypterSpreadOverThreeMethodsIsDecryptedStatically()
        {
            var key = Enumerable.Range(1, 32).Select(x => (byte)(x * 7)).ToArray();
            var iv = Enumerable.Range(1, 16).Select(x => (byte)(x * 11)).ToArray();
            // 22 bytes: exercises the trailing partial dword too.
            var table = Record("Hello").Concat(Record("ab")).ToArray();

            var module = new ModuleDefUser("t.dll") { Kind = ModuleKind.Dll };
            new AssemblyDefUser("t").Modules.Add(module);
            module.Resources.Add(new EmbeddedResource("res", Encrypt(table, key, iv)));

            var types = module.CorLibTypes;
            var bytes = new SZArraySig(types.Byte);
            var stream = types.GetTypeRef("System.IO", "Stream").ToTypeSig();
            var type = new TypeDefUser("Ns", "Runtime", types.Object.TypeDefOrRef);
            module.Types.Add(type);

            var cipher = AddMethod(type, "Cipher", MethodSig.CreateStatic(types.Void, bytes, bytes, bytes));
            var sum = cipher.Body.Variables.Add(new Local(types.UInt32));
            var start = OpCodes.Ldloc.ToInstruction(sum);
            var otherwise = OpCodes.Ldc_I4_6.ToInstruction();
            foreach (var instruction in new[]
                     {
                         OpCodes.Ldarg_0.ToInstruction(), OpCodes.Brfalse.ToInstruction(otherwise),
                         OpCodes.Ldc_I4_5.ToInstruction(), OpCodes.Stloc.ToInstruction(sum),
                         OpCodes.Br.ToInstruction(start),
                         otherwise, OpCodes.Stloc.ToInstruction(sum),
                         start, OpCodes.Ldloc.ToInstruction(sum), OpCodes.Ldc_I4.ToInstruction(unchecked((int)Magic)),
                         OpCodes.Xor.ToInstruction(), OpCodes.Conv_R_Un.ToInstruction(),
                         OpCodes.Conv_R8.ToInstruction(), OpCodes.Conv_U4.ToInstruction(),
                         OpCodes.Add.ToInstruction(), OpCodes.Stloc.ToInstruction(sum)
                     })
                cipher.Body.Instructions.Add(instruction);
            for (var i = 0; i < 4; i++) // stands in for the code that writes the output
            {
                cipher.Body.Instructions.Add(OpCodes.Ldloc.ToInstruction(sum));
                cipher.Body.Instructions.Add(OpCodes.Stloc.ToInstruction(sum));
            }

            cipher.Body.Instructions.Add(OpCodes.Ret.ToInstruction());

            var setup = AddMethod(type, "Setup", MethodSig.CreateStatic(types.Void, stream, types.Int32));
            var keyLocal = AddArray(setup, key, bytes);
            var ivLocal = AddArray(setup, iv, bytes);
            setup.Body.Instructions.Add(OpCodes.Ldloc.ToInstruction(keyLocal));
            setup.Body.Instructions.Add(OpCodes.Ldloc.ToInstruction(ivLocal));
            setup.Body.Instructions.Add(OpCodes.Ldnull.ToInstruction());
            setup.Body.Instructions.Add(OpCodes.Call.ToInstruction(cipher));
            setup.Body.Instructions.Add(OpCodes.Ret.ToInstruction());

            var decrypter = AddMethod(type, "Get", MethodSig.CreateStatic(types.String, types.Int32));
            var assembly = types.GetTypeRef("System.Reflection", "Assembly");
            foreach (var instruction in new[]
                     {
                         OpCodes.Ldnull.ToInstruction(), OpCodes.Ldstr.ToInstruction("res"),
                         OpCodes.Callvirt.ToInstruction(new MemberRefUser(module, "GetManifestResourceStream",
                             MethodSig.CreateInstance(stream, types.String), assembly)),
                         OpCodes.Ldarg_0.ToInstruction(), OpCodes.Call.ToInstruction(setup),
                         OpCodes.Ldstr.ToInstruction(""), OpCodes.Ret.ToInstruction()
                     })
                decrypter.Body.Instructions.Add(instruction);

            var user = new TypeDefUser("Ns", "User", types.Object.TypeDefOrRef);
            module.Types.Add(user);
            var secondRecord = Record("Hello").Length;
            foreach (var offset in new[] { 0, secondRecord, 2 })
            {
                var caller = AddMethod(user, "M" + offset, MethodSig.CreateStatic(types.String));
                caller.Body.Instructions.Add(OpCodes.Ldc_I4.ToInstruction(offset));
                caller.Body.Instructions.Add(OpCodes.Call.ToInstruction(decrypter));
                caller.Body.Instructions.Add(OpCodes.Ret.ToInstruction());
            }

            var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".dll");
            module.Write(path);
            try
            {
                var context = new Context(new Options(new[] { path, "--no-pause", "--static-only" }), new Logger());
                Assert.True(context.Load());

                new StringDecrypter().Run(context);

                string Inlined(int offset) => (string)context.Module.Find("Ns.User", true).FindMethod("M" + offset)
                    .Body.Instructions.Single(x => x.OpCode == OpCodes.Ldstr).Operand;
                Assert.Equal("Hello", Inlined(0));
                Assert.Equal("ab", Inlined(secondRecord));
                Assert.Equal("", Inlined(2)); // not a record start: the runtime returns an empty string
                context.Module.Dispose();
            }
            finally
            {
                try { File.Delete(path); } catch (IOException) { }
            }
        }

        [Fact]
        public void StringTableMustBeConsumedExactly()
        {
            var table = Record("a").Concat(Record("bc")).ToArray();
            Assert.Equal(new[] { 0, 6 }, StringDecrypter.GetStringOffsets(table).OrderBy(x => x));
            Assert.Null(StringDecrypter.GetStringOffsets(table.Concat(new byte[] { 1 }).ToArray()));
            Assert.Null(StringDecrypter.GetStringOffsets(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF }));
            Assert.Null(StringDecrypter.GetStringOffsets(new byte[] { 9, 0, 0, 0, 1 }));
        }

        private static byte[] Record(string text)
        {
            var data = Encoding.Unicode.GetBytes(text);
            return BitConverter.GetBytes(data.Length).Concat(data).ToArray();
        }

        private static byte[] Encrypt(byte[] data, byte[] key, byte[] iv)
        {
            var mixed = (byte[])key.Clone();
            for (var i = 0; i < iv.Length; i++)
                mixed[i] ^= iv[i];

            var result = new byte[data.Length];
            var sum = 0U;
            for (var i = 0; i < data.Length; i++)
            {
                if (i % 4 == 0)
                {
                    sum += BitConverter.ToUInt32(mixed, i % mixed.Length);
                    sum += sum ^ Magic;
                }

                result[i] = (byte)(data[i] ^ (sum >> (i % 4 * 8)));
            }

            return result;
        }

        private static MethodDef AddMethod(TypeDef type, string name, MethodSig signature)
        {
            var method = new MethodDefUser(name, signature, MethodAttributes.Public | MethodAttributes.Static)
            {
                Body = new CilBody { InitLocals = true }
            };
            type.Methods.Add(method);
            return method;
        }

        private static Local AddArray(MethodDef method, byte[] data, TypeSig type)
        {
            var local = method.Body.Variables.Add(new Local(type));
            var instructions = method.Body.Instructions;
            instructions.Add(OpCodes.Ldc_I4.ToInstruction(data.Length));
            instructions.Add(OpCodes.Newarr.ToInstruction(method.Module.CorLibTypes.Byte.TypeDefOrRef));
            instructions.Add(OpCodes.Stloc.ToInstruction(local));
            for (var i = 0; i < data.Length; i++)
            {
                instructions.Add(OpCodes.Ldloc.ToInstruction(local));
                instructions.Add(OpCodes.Ldc_I4.ToInstruction(i));
                instructions.Add(OpCodes.Ldc_I4.ToInstruction((int)data[i]));
                instructions.Add(OpCodes.Stelem_I1.ToInstruction());
            }

            return local;
        }
    }
}
