using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.De4dot;
using Xunit;

namespace NETReactorSlayer.Tests
{
    public class TypesRestorerTests
    {
        /// <summary>
        /// A static method whose object parameter is only ever seen as Concrete:
        ///   Target(object o) { (Concrete)o; }
        /// which is exactly the pattern the restorer turns into Target(Concrete o).
        /// </summary>
        private static (ModuleDef module, MethodDef target) Build(bool delegateTarget)
        {
            var module = new ModuleDefUser("t");
            var type = new TypeDefUser("Ns", "T", module.CorLibTypes.Object.TypeDefOrRef);
            module.Types.Add(type);
            var concrete = new TypeDefUser("Ns", "Concrete", module.CorLibTypes.Object.TypeDefOrRef);
            module.Types.Add(concrete);

            var target = new MethodDefUser("Target",
                MethodSig.CreateStatic(module.CorLibTypes.Void, module.CorLibTypes.Object),
                MethodAttributes.Static | MethodAttributes.Public);
            type.Methods.Add(target);
            var body = target.Body = new CilBody();
            body.Instructions.Add(OpCodes.Ldarg_0.ToInstruction());
            body.Instructions.Add(OpCodes.Castclass.ToInstruction(concrete));
            body.Instructions.Add(OpCodes.Pop.ToInstruction());
            body.Instructions.Add(OpCodes.Ret.ToInstruction());

            if (delegateTarget)
            {
                var host = new MethodDefUser("Host",
                    MethodSig.CreateStatic(module.CorLibTypes.Void),
                    MethodAttributes.Static | MethodAttributes.Public);
                type.Methods.Add(host);
                var hostBody = host.Body = new CilBody();
                hostBody.Instructions.Add(OpCodes.Ldnull.ToInstruction());
                hostBody.Instructions.Add(OpCodes.Ldftn.ToInstruction(target));
                hostBody.Instructions.Add(OpCodes.Pop.ToInstruction());
                hostBody.Instructions.Add(OpCodes.Ret.ToInstruction());
            }

            return (module, target);
        }

        [Fact]
        public void RestoresObjectParameterWhenNothingBindsTheSignature()
        {
            var (module, target) = Build(delegateTarget: false);
            new TypesRestorer(module).Deobfuscate();

            // The restorer narrows the parameter to the only type ever seen. This is the behaviour the
            // delegate test below guards, so it has to actually happen here for that test to mean anything.
            Assert.Equal(ElementType.Class, target.MethodSig.Params[0].ElementType);
            var narrowed = target.MethodSig.Params[0].ToTypeDefOrRef();
            Assert.NotNull(narrowed);
            Assert.Equal("Concrete", narrowed!.Name);
        }

        // ldftn hands the method to a delegate ctor, which binds once against the delegate type's Invoke
        // signature. Retyping the target's parameter leaves that pair mismatched.
        [Fact]
        public void KeepsSignatureOfMethodUsedAsDelegateTarget()
        {
            var (module, target) = Build(delegateTarget: true);
            new TypesRestorer(module).Deobfuscate();

            Assert.Equal(ElementType.Object, target.MethodSig.Params[0].ElementType);
            Assert.Equal(4, target.Body.Instructions.Count);
            Assert.Contains(target.Body.Instructions, x => x.OpCode.Code == Code.Castclass);
        }

        /// <summary>
        /// Field used like NET Reactor does it in the wild: the address is stored into an `object&` local.
        ///   object field_0;
        ///   M() { object& p = ldflda field_0; }   // retyping field_0 to string makes the store invalid
        /// </summary>
        private static (ModuleDef module, FieldDef field, MethodDef user) BuildWithAddressTakenField(
            bool addressTaken)
        {
            var module = new ModuleDefUser("t");
            var type = new TypeDefUser("Ns", "T", module.CorLibTypes.Object.TypeDefOrRef);
            module.Types.Add(type);
            var concrete = new TypeDefUser("Ns", "Concrete", module.CorLibTypes.Object.TypeDefOrRef);
            module.Types.Add(concrete);

            var field = new FieldDefUser("field_0", new FieldSig(module.CorLibTypes.Object),
                FieldAttributes.Public);
            type.Fields.Add(field);

            // The restorer learns "this field only ever holds Concrete" from an argument position.
            var user = new MethodDefUser("Use",
                MethodSig.CreateStatic(module.CorLibTypes.Void, module.CorLibTypes.Object),
                MethodAttributes.Static | MethodAttributes.Public);
            type.Methods.Add(user);
            var body = user.Body = new CilBody();
            body.Instructions.Add(OpCodes.Ldarg_0.ToInstruction());
            body.Instructions.Add(OpCodes.Stsfld.ToInstruction(field));
            if (addressTaken)
            {
                body.Instructions.Add(OpCodes.Ldsflda.ToInstruction(field));
                body.Instructions.Add(OpCodes.Pop.ToInstruction());
            }

            body.Instructions.Add(OpCodes.Ret.ToInstruction());
            return (module, field, user);
        }

        [Fact]
        public void KeepsTypeOfFieldWhoseAddressIsTaken()
        {
            var (module, field, _) = BuildWithAddressTakenField(addressTaken: true);
            new TypesRestorer(module).Deobfuscate();

            Assert.Equal(ElementType.Object, field.FieldSig.Type.ElementType);
        }

        [Fact]
        public void FieldAccessTypesTheOwnerNotTheFieldValue()
        {
            var module = new ModuleDefUser("t");
            var owner = new TypeDefUser("Ns", "Owner", module.CorLibTypes.Object.TypeDefOrRef);
            module.Types.Add(owner);
            var field = new FieldDefUser("Text", new FieldSig(module.CorLibTypes.String), FieldAttributes.Public);
            owner.Fields.Add(field);
            var method = new MethodDefUser("Read",
                MethodSig.CreateStatic(module.CorLibTypes.String, module.CorLibTypes.Object),
                MethodAttributes.Static | MethodAttributes.Public) { Body = new CilBody() };
            owner.Methods.Add(method);
            method.Parameters.UpdateParameterTypes();
            method.Body.Instructions.Add(OpCodes.Ldarg_0.ToInstruction());
            method.Body.Instructions.Add(OpCodes.Ldfld.ToInstruction(field));
            method.Body.Instructions.Add(OpCodes.Ret.ToInstruction());

            new NETReactorSlayer.De4dot.TypesRestorer(module).Deobfuscate();

            Assert.Equal("Ns.Owner", method.MethodSig.Params[0].FullName);
        }

        [Fact]
        public void VoidMethodNamedLikeAGetterDoesNotStopTheRenamer()
        {
            var user = new ModuleDefUser("t.dll");
            new AssemblyDefUser("t").Modules.Add(user);
            var type = new TypeDefUser("Ns", "Program", user.CorLibTypes.Object.TypeDefOrRef);
            user.Types.Add(type);
            foreach (var (name, result) in new[]
                         { ("get_Nothing", user.CorLibTypes.Void), ("get_Value", user.CorLibTypes.Int32) })
            {
                var method = new MethodDefUser(name, MethodSig.CreateStatic(result),
                    MethodAttributes.Static | MethodAttributes.Public) { Body = new CilBody() };
                if (result.ElementType != ElementType.Void)
                    method.Body.Instructions.Add(OpCodes.Ldc_I4_0.ToInstruction());
                method.Body.Instructions.Add(OpCodes.Ret.ToInstruction());
                type.Methods.Add(method);
            }

            var stream = new System.IO.MemoryStream();
            user.Write(stream);
            var module = ModuleDefMD.Load(stream.ToArray());
            var file = new NETReactorSlayer.De4dot.ObfuscatedFile(module,
                new NETReactorSlayer.De4dot.DeobfuscatorInfo(module, false).CreateDeobfuscator());
            file.DeobfuscatorOptions.RenamerFlags |= NETReactorSlayer.De4dot.Renamer.RenamerFlags.RenameProperties |
                NETReactorSlayer.De4dot.Renamer.RenamerFlags.RestoreProperties |
                NETReactorSlayer.De4dot.Renamer.RenamerFlags.RestorePropertiesFromNames;

            new NETReactorSlayer.De4dot.Renamer.Renamer(file).Rename();

            Assert.Equal("Value", Assert.Single(module.Find("Ns.Program", false).Properties).Name.String);
        }
    }
}
