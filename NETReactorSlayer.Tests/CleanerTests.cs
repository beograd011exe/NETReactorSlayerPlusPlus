using System;
using System.IO;
using System.Linq;
using dnlib.DotNet;
using NETReactorSlayer.Core;
using NETReactorSlayer.Core.Stages;
using Xunit;

namespace NETReactorSlayer.Tests
{
    public class CleanerTests
    {
        // An attribute names a type in its blob, which dnlib parses on first use through a type finder that walks
        // Module.Types. Removing a type under that walk left the attribute unparsed, so the renamer missed it.
        [Fact]
        public void TypeArgumentsOfAttributesStillResolveAfterTypesWereRemoved()
        {
            var user = new ModuleDefUser("t.dll") { Kind = ModuleKind.Dll };
            new AssemblyDefUser("t").Modules.Add(user);
            var types = new[] { "First", "Dead", "Owner", "Provider" }
                .Select(x => new TypeDefUser("Ns", x, user.CorLibTypes.Object.TypeDefOrRef)).ToArray();
            foreach (var type in types)
                user.Types.Add(type);
            var typeSig = user.CorLibTypes.GetTypeRef("System", "Type").ToTypeSig();
            var ctor = new MemberRefUser(user, ".ctor", MethodSig.CreateInstance(user.CorLibTypes.Void, typeSig),
                user.CorLibTypes.GetTypeRef("System.Diagnostics", "DebuggerTypeProxyAttribute"));
            types[2].CustomAttributes.Add(new CustomAttribute(ctor, new[] { new CAArgument(typeSig, types[3].ToTypeSig()) }));

            var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".dll");
            user.Write(path);
            try
            {
                var context = new Context(new Options(new[] { path, "--no-pause", "--static-only" }), new Logger());
                Assert.True(context.Load());
                var module = context.Module;
                Assert.NotNull(module.Find("Ns.First", true)); // starts the walk
                Cleaner.AddTypeToBeRemoved(module.Types.Single(x => x.Name == "Dead"));

                new Cleaner().Run(context);

                Assert.DoesNotContain(module.Types, x => x.Name == "Dead");
                var attribute = module.Types.Single(x => x.Name == "Owner").CustomAttributes.Single();
                Assert.False(attribute.IsRawBlob);
                Assert.Same(module.Types.Single(x => x.Name == "Provider"),
                    ((TypeSig)attribute.ConstructorArguments[0].Value).ToTypeDefOrRef());
                module.Dispose();
            }
            finally
            {
                try { File.Delete(path); } catch (IOException) { }
            }
        }

        // NE 6.5 keeps its license provider reachable only through [LicenseProvider(typeof(provider))] on the VB
        // entry type: no IL references it, so the reference walk alone deleted the provider and
        // LicenseManager.Validate threw LicenseException on startup.
        [Fact]
        public void TypeReferencedByAttributeArgumentIsNotRemoved()
        {
            var user = new ModuleDefUser("t.dll") { Kind = ModuleKind.Dll };
            new AssemblyDefUser("t").Modules.Add(user);
            var owner = new TypeDefUser("Ns", "Owner", user.CorLibTypes.Object.TypeDefOrRef);
            var provider = new TypeDefUser("Ns", "Provider", user.CorLibTypes.Object.TypeDefOrRef);
            user.Types.Add(owner);
            user.Types.Add(provider);
            var typeSig = user.CorLibTypes.GetTypeRef("System", "Type").ToTypeSig();
            var ctor = new MemberRefUser(user, ".ctor", MethodSig.CreateInstance(user.CorLibTypes.Void, typeSig),
                user.CorLibTypes.GetTypeRef("System.ComponentModel", "LicenseProviderAttribute"));
            owner.CustomAttributes.Add(new CustomAttribute(ctor, new[] { new CAArgument(typeSig, provider.ToTypeSig()) }));

            var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".dll");
            user.Write(path);
            try
            {
                var context = new Context(new Options(new[] { path, "--no-pause", "--static-only" }), new Logger());
                Assert.True(context.Load());
                var module = context.Module;
                Cleaner.AddTypeToBeRemoved(module.Find("Ns.Provider", true));

                new Cleaner().Run(context);

                Assert.NotNull(module.Find("Ns.Provider", true));
                module.Dispose();
            }
            finally
            {
                try { File.Delete(path); } catch (IOException) { }
            }
        }
    }
}
