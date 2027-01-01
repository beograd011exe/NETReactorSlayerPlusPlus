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
using de4dot.blocks;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Helper;

namespace NETReactorSlayer.Core.Stages
{
    internal class Cleaner : IStage
    {
        public void Run(IContext context)
        {
            Context = context;
            FindAndRemoveEmptyMethods();
            FixMdHeaderVersion();
            FixEntrypoint();
            RemoveSuppressIldasm();
            RemoveCallsToObfuscatorTypes();
            RemoveJunks();
            RemoveObfuscatorTypes();
        }

        // .NET Reactor flags the assembly (and sometimes members) with SuppressIldasmAttribute so ILDasm
        // refuses to open the output. Nothing in the slayed assembly still needs it; strip it everywhere.
        private void RemoveSuppressIldasm()
        {
            var removed = 0;
            void Strip(IHasCustomAttribute holder)
            {
                try
                {
                    for (var i = 0; i < holder.CustomAttributes.Count; i++)
                        if (holder.CustomAttributes[i].TypeFullName ==
                            "System.Runtime.CompilerServices.SuppressIldasmAttribute")
                        {
                            holder.CustomAttributes.RemoveAt(i);
                            i--;
                            removed++;
                        }
                }
                catch { }
            }

            Strip(Context.Module);
            if (Context.Module.Assembly != null)
                Strip(Context.Module.Assembly);
            foreach (var type in Context.Module.GetTypes())
            {
                Strip(type);
                foreach (var method in type.Methods)
                    Strip(method);
                foreach (var field in type.Fields)
                    Strip(field);
            }

            if (removed > 0)
                Context.Logger.Info($"{removed} SuppressIldasmAttribute(s) removed (anti-ILDASM disabled).");
        }

        public static void AddCallToBeRemoved(MethodDef method)
        {
            if (method == null || CallsToRemove.Any(x => x.MDToken.ToInt32() == method.MDToken.ToInt32()))
                return;
            MethodsToRemove.Add(method);
            CallsToRemove.Add(method);
        }

        public static void AddMethodToBeRemoved(MethodDef method)
        {
            if (method == null || MethodsToRemove.Any(x => x.MDToken.ToInt32() == method.MDToken.ToInt32()))
                return;
            MethodsToRemove.Add(method);
        }

        public static void AddResourceToBeRemoved(Resource resource)
        {
            if (resource == null || ResourcesToRemove.Any(x => x.Name == resource.Name))
                return;
            ResourcesToRemove.Add(resource);
        }

        public static void AddTypeToBeRemoved(ITypeDefOrRef type) => TypesToRemove.Add(type);

        private void RemoveJunks()
        {
            if (!Context.Options.RemoveJunks)
                return;

            foreach (var type in Context.Module.GetTypes().ToList())
            {
                DeleteEmptyConstructors(type);

                foreach (var method in type.Methods.ToList())
                {
                    RemoveAttributes(method);

                    if (!method.HasBody)
                        continue;

                    if (RemoveMethodIfDnrTrial(method))
                        continue;

                    FindAndRemoveDummyTypes(method);

                    if (RemoveMethodIfDummy(method))
                        continue;

                    SimpleDeobfuscator.Deobfuscate(method);
                }

                foreach (var field in type.Fields)
                    RemoveAttributes(field);
            }
        }

        private void RemoveObfuscatorTypes()
        {
            if (Context.Options.KeepObfuscatorTypes)
                return;
            KeepStillReferenced();
            foreach (var method in MethodsToRemove)
                try
                {
                    method.DeclaringType.Remove(method);
                }
                catch { }

            foreach (var typeDef in TypesToRemove.Select(type => type.ResolveTypeDef()))
                try
                {
                    RemoveType(typeDef);
                }
                catch { }

            // A kept decrypter still loads its resource by name (GetManifestResourceStream("...")); deleting it
            // turns a partly decrypted but working binary into one that throws at the first remaining call.
            var liveNames = new HashSet<string>(Context.Module.GetTypes().SelectMany(x => x.Methods)
                .Where(x => x.HasBody && x.Body.HasInstructions)
                .SelectMany(x => x.Body.Instructions)
                .Where(x => x.OpCode.Code == Code.Ldstr && x.Operand is string)
                .Select(x => (string)x.Operand));
            var keptResources = 0;
            foreach (var rsrc in ResourcesToRemove)
                try
                {
                    if (liveNames.Contains(rsrc.Name.String))
                    {
                        keptResources++;
                        continue;
                    }

                    Context.Module.Resources.Remove(Context.Module.Resources.Find(rsrc.Name));
                }
                catch { }

            if (keptResources > 0)
                Context.Logger.Warn($"Kept {keptResources} obfuscator resource(s) still loaded by remaining code.");
        }

        // dnlib's type finder walks Module.Types lazily and throws once the list has changed. It swallows that while
        // parsing attributes, whose type arguments would then keep their old names through the renamer.
        private void RemoveType(TypeDef type)
        {
            if (type.DeclaringType != null)
                type.DeclaringType.NestedTypes.Remove(type);
            else
                Context.Module.Types.Remove(type);
            Context.Module.ResetTypeDefFindCache();
        }

        // Never delete a method/type that surviving code still calls: e.g. a string decrypter whose call
        // sites were only partly inlined. Deleting it would leave calls to a missing method in the output.
        // ponytail: only instruction operands are checked, not signatures/attributes/field types.
        private void KeepStillReferenced()
        {
            var dyingMethods = new HashSet<MethodDef>(MethodsToRemove.Where(x => x?.DeclaringType != null));
            var dyingTypes = new HashSet<TypeDef>(TypesToRemove.Select(x => x?.ResolveTypeDef()).Where(x => x != null));

            TypeDef DyingTypeOf(TypeDef type)
            {
                for (; type != null; type = type.DeclaringType)
                    if (dyingTypes.Contains(type))
                        return type;
                return null;
            }

            bool IsDying(MethodDef method) => dyingMethods.Contains(method) || DyingTypeOf(method.DeclaringType) != null;

            var keptMethods = new List<MethodDef>();
            var keptTypes = new List<TypeDef>();

            // Custom attributes can reference a NE runtime type that surviving code still needs at run time:
            // e.g. [LicenseProvider(typeof(<NE license provider>))] on the VB entry type. KeepStillReferenced
            // only inspects IL operands, so without this pass Cleaner deletes the provider (and its nested
            // License implementation) and LicenseManager.Validate throws LicenseException on startup.
            foreach (var attrType in AttributeReferencedTypes())
            {
                for (var t = attrType; t != null; t = t.DeclaringType)
                    if (dyingTypes.Remove(t))
                        keptTypes.Add(t);
            }

            bool changed;
            do
            {
                changed = false;
                foreach (var method in Context.Module.GetTypes().SelectMany(x => x.Methods)
                             .Where(x => x.HasBody && x.Body.HasInstructions && !IsDying(x)).ToList())
                foreach (var instr in method.Body.Instructions)
                {
                    // MethodCallRemover (and de4dot passes) may leave a Nop in place of a removed call.
                    // A Nop can carry a stale operand in memory; it is not a reference, so skip it or the
                    // obfuscator method whose calls were just stripped would be kept as "still referenced".
                    if (instr.OpCode.Code == Code.Nop)
                        continue;
                    var target = LocalMember(instr.Operand);
                    if (target == null)
                        continue;
                    if (target is MethodDef targetMethod && dyingMethods.Remove(targetMethod))
                    {
                        keptMethods.Add(targetMethod);
                        changed = true;
                    }

                    var targetType = target as TypeDef ?? (target as IMemberDef)?.DeclaringType;
                    if (DyingTypeOf(targetType) is not { } dyingType)
                        continue;
                    dyingTypes.Remove(dyingType);
                    keptTypes.Add(dyingType);
                    changed = true;
                }
            } while (changed);

            if (keptMethods.Count == 0 && keptTypes.Count == 0)
                return;
            MethodsToRemove.RemoveAll(x => keptMethods.Contains(x));
            TypesToRemove.RemoveAll(x => keptTypes.Contains(x.ResolveTypeDef()));
            Context.Logger.Warn(
                $"Kept {keptMethods.Count} obfuscator method(s) and {keptTypes.Count} type(s) still referenced by code: " +
                string.Join(", ", keptMethods.Select(x => $"0x{x.MDToken.Raw:X8}")
                    .Concat(keptTypes.Select(x => $"0x{x.MDToken.Raw:X8}")).Take(20)));
        }

        private IEnumerable<TypeDef> AttributeReferencedTypes()
        {
            var result = new List<TypeDef>();
            void Scan(CustomAttributeCollection attrs)
            {
                if (attrs == null)
                    return;
                foreach (var attr in attrs)
                    try
                    {
                        foreach (var arg in attr.ConstructorArguments)
                        {
                            var tr = arg.Value switch
                            {
                                TypeDef td => td,
                                ITypeDefOrRef it => it,
                                ClassSig cs => cs.TypeDefOrRef,
                                ValueTypeSig vs => vs.TypeDefOrRef,
                                _ => null
                            };
                            if (tr?.ResolveTypeDef() is TypeDef resolved)
                                result.Add(resolved);
                        }
                    }
                    catch { }
            }

            Scan(Context.Module.Assembly?.CustomAttributes);
            Scan(Context.Module.CustomAttributes);
            foreach (var type in Context.Module.GetTypes())
            {
                Scan(type.CustomAttributes);
                foreach (var field in type.Fields) Scan(field.CustomAttributes);
                foreach (var prop in type.Properties) Scan(prop.CustomAttributes);
                foreach (var evt in type.Events) Scan(evt.CustomAttributes);
                foreach (var method in type.Methods)
                {
                    Scan(method.CustomAttributes);
                }
            }
            return result;
        }

        private IMemberRef LocalMember(object operand)
        {
            try
            {
                IMemberRef member = operand switch
                {
                    MethodDef or FieldDef or TypeDef => (IMemberRef)operand,
                    MethodSpec spec => LocalMember(spec.Method),
                    MemberRef { DeclaringType.ScopeType: TypeDef } memberRef => memberRef.IsMethodRef
                        ? memberRef.ResolveMethod()
                        : memberRef.ResolveField(),
                    _ => null
                };
                return member?.Module == Context.Module ? member : null;
            }
            catch { return null; }
        }

        private void FixEntrypoint()
        {
            try
            {
                if (!Context.Module.IsEntryPointValid ||
                    !Context.Module.EntryPoint.DeclaringType.Name.Contains("<PrivateImplementationDetails>"))
                    return;
                if ((Context.Module.EntryPoint.Body.Instructions
                        .Last(x => x.OpCode == OpCodes.Call && x.Operand is IMethod iMethod &&
                                   iMethod.ResolveMethodDef().IsStatic).Operand as IMethod)
                    .ResolveMethodDef() is not { } entryPoint)
                    return;
                foreach (var attribute in Context.Module.EntryPoint.CustomAttributes)
                    entryPoint.CustomAttributes.Add(attribute);
                if (entryPoint.HasParams() && Context.Module.EntryPoint.HasParams() &&
                    entryPoint.Parameters.First().Type.FullName == "System.Object")
                    entryPoint.Parameters.First().Type = Context.Module.EntryPoint.Parameters.First().Type;
                RemoveType(Context.Module.EntryPoint.DeclaringType);
                Context.Logger.Info(
                    $"Entrypoint fixed: {Context.Module.EntryPoint.MDToken.ToInt32()} -> {entryPoint.MDToken.ToInt32()}");
                Context.Module.EntryPoint = entryPoint;
            }
            catch { }
        }

        private void FixMdHeaderVersion()
        {
            if (Context.Module.TablesHeaderVersion == 0x0101)
                Context.Module.TablesHeaderVersion = 0x0200;
        }

        private void RemoveCallsToObfuscatorTypes()
        {
            if (!Context.Options.RemoveCallsToObfuscatorTypes || CallsToRemove.Count <= 0)
                return;

            try
            {
                var count = MethodCallRemover.RemoveCalls(Context, CallsToRemove.ToList());
                if (count > 0)
                    Context.Logger.Info(
                        $"{count} Calls to obfuscator types removed.");
                else
                    Context.Logger.Warn("Couldn't find any call to the obfuscator types.");
            }
            catch { }
        }

        private void FindAndRemoveDummyTypes(MethodDef method)
        {
            try
            {
                if (_methodCallCounter == null ||
                    (!method.IsConstructor && !method.IsStaticConstructor &&
                     method != Context.Module.EntryPoint))
                    return;
                foreach (var calledMethod in from calledMethod in DotNetUtils.GetCalledMethods(Context.Module, method)
                         where calledMethod.IsStatic && calledMethod.Body != null
                         where DotNetUtils.IsMethod(calledMethod, "System.Void", "()")
                         where IsEmptyMethod(calledMethod)
                         select calledMethod)
                    _methodCallCounter?.Add(calledMethod);

                var numCalls = 0;
                var methodDef = (MethodDef)_methodCallCounter?.Most(out numCalls);
                if (numCalls < 10)
                    return;
                MethodCallRemover.RemoveCalls(Context, methodDef);
                try
                {
                    RemoveType(methodDef?.DeclaringType);
                }
                catch { }

                _methodCallCounter = null;
            }
            catch { }
        }

        private static bool RemoveMethodIfDummy(MethodDef method)
        {
            try
            {
                if (method.Body.Instructions.Count == 4 &&
                    method.Body.Instructions[0].OpCode.Equals(OpCodes.Ldsfld) &&
                    method.Body.Instructions[1].OpCode.Equals(OpCodes.Ldnull) &&
                    method.Body.Instructions[2].OpCode.Equals(OpCodes.Ceq) &&
                    method.Body.Instructions[3].OpCode.Equals(OpCodes.Ret))
                    if (method.Body.Instructions[0].Operand is FieldDef { IsPublic: false } field &&
                        (field.FieldType.FullName == "System.Object" || (field.DeclaringType != null &&
                                                                         field.FieldType.FullName ==
                                                                         field.DeclaringType.FullName)))
                        foreach (var method2 in method.DeclaringType.Methods
                                     .Where(x => x.HasBody && x.Body.HasInstructions && x.Body.Instructions.Count == 2)
                                     .ToList().Where(method2 => !method2.IsPublic &&
                                                                (method2.ReturnType.FullName == "System.Object" ||
                                                                 (method2.DeclaringType != null &&
                                                                  method2.ReturnType.FullName ==
                                                                  field.DeclaringType.FullName)))
                                     .Where(method2 => method2.Body.Instructions[0].OpCode.Equals(OpCodes.Ldsfld) &&
                                                       method2.Body.Instructions[1].OpCode.Equals(OpCodes.Ret)))
                        {
                            if (method2.Body.Instructions[0].Operand is not FieldDef field2 ||
                                field2.MDToken.ToInt32() != field.MDToken.ToInt32())
                                continue;
                            try { method.DeclaringType.Remove(method); } catch { }

                            try { method2.DeclaringType.Remove(method2); } catch { }

                            try { field.DeclaringType.Fields.Remove(field); } catch { }

                            return true;
                        }
            }
            catch { }

            return false;
        }

        private void FindAndRemoveEmptyMethods()
        {
            if (!Context.Options.RemoveJunks)
                return;
            foreach (var method in Context.Module.GetTypes().SelectMany(type => type.Methods.Where(x => x.HasBody)))
                try
                {
                    if (method.DeclaringType == null ||
                        !DotNetUtils.IsMethod(method, "System.Void", "()") ||
                        !method.IsStatic ||
                        !method.IsAssembly ||
                        !DotNetUtils.IsEmpty(method) ||
                        method.DeclaringType.Methods.Any(x => DotNetUtils.GetMethodCalls(x).Contains(method)))
                        continue;
                    AddCallToBeRemoved(method);
                }
                catch { }
        }

        private bool RemoveMethodIfDnrTrial(MethodDef method)
        {
            // Fixed12: newer NE builds word the nag differently, so match the stable part of the message.
            if (!method.Body.HasInstructions || !method.Body.Instructions.Any(x =>
                    x.OpCode.Equals(OpCodes.Ldstr) && x.Operand is string text &&
                    text.Contains("protected by an unregistered version of Eziriz")))
                return false;

            if (method.DeclaringType is { BaseType.FullName: "System.Windows.Forms.Form" })
                return false;

            // Only void() calls are removed (MethodCallRemover), so the stack stays balanced.
            MethodCallRemover.RemoveCalls(Context, method);
            if (method.DeclaringType is { IsGlobalModuleType: false } && !method.DeclaringType.IsPublic)
                AddTypeToBeRemoved(method.DeclaringType); // goes through the still-referenced guard
            else if (DotNetUtils.IsMethod(method, "System.Void", "()"))
                method.Body = new CilBody { Instructions = { OpCodes.Ret.ToInstruction() } };
            return true;
        }

        private static bool GetMethodImplOptions(CustomAttribute cA, ref int value)
        {
            if (cA.IsRawBlob)
                return false;
            if (cA.ConstructorArguments.Count != 1)
                return false;
            if (cA.ConstructorArguments[0].Type.ElementType != ElementType.I2 &&
                cA.ConstructorArguments[0].Type.FullName != "System.Runtime.CompilerServices.MethodImplOptions")
                return false;
            var arg = cA.ConstructorArguments[0].Value;
            switch (arg)
            {
                case short @int:
                    value = @int;
                    return true;
                case int int1:
                    value = int1;
                    return true;
                default:
                    return false;
            }
        }

        private static void RemoveAttributes(IHasCustomAttribute member)
        {
            try
            {
                if (member is MethodDef method)
                {
                    // Synchronized is left alone: it is user-visible locking semantics, not obfuscator noise.
                    method.IsNoInlining = false;
                    method.IsNoOptimization = false;
                }

                for (var i = 0; i < member.CustomAttributes.Count; i++)
                    try
                    {
                        var cattr = member.CustomAttributes[i];
                        if (cattr.Constructor.FullName ==
                            "System.Void System.Diagnostics.DebuggerHiddenAttribute::.ctor()")
                        {
                            member.CustomAttributes.RemoveAt(i);
                            i--;
                            continue;
                        }

                        switch (cattr.TypeFullName)
                        {
                            case "System.Diagnostics.DebuggerStepThroughAttribute":
                                member.CustomAttributes.RemoveAt(i);
                                i--;
                                continue;
                            case "System.Diagnostics.DebuggerNonUserCodeAttribute":
                                member.CustomAttributes.RemoveAt(i);
                                i--;
                                continue;
                            case "System.Diagnostics.DebuggerBrowsableAttribute":
                                member.CustomAttributes.RemoveAt(i);
                                i--;
                                continue;
                        }

                        if (cattr.TypeFullName != "System.Runtime.CompilerServices.MethodImplAttribute")
                            continue;
                        var options = 0;
                        if (!GetMethodImplOptions(cattr, ref options))
                            continue;
                        if (options != 0 && options != (int)MethodImplAttributes.NoInlining)
                            continue;
                        member.CustomAttributes.RemoveAt(i);
                        i--;
                    }
                    catch { }
            }
            catch { }
        }

        private static void DeleteEmptyConstructors(TypeDef type)
        {
            var cctor = type.FindStaticConstructor();
            if (cctor == null || !DotNetUtils.IsEmpty(cctor))
                return;
            try { cctor.DeclaringType.Methods.Remove(cctor); } catch { }
        }

        private static bool IsEmptyMethod(MethodDef methodDef)
        {
            if (!DotNetUtils.IsEmptyObfuscated(methodDef))
                return false;

            var type = methodDef.DeclaringType;
            if (type.HasEvents || type.HasProperties)
                return false;
            if (type.Fields.Count != 1 && type.Fields.Count != 2)
                return false;
            switch (type.Fields.Count)
            {
                case 2 when !(type.Fields.Any(x => x.FieldType.FullName == "System.Boolean") &&
                              type.Fields.Any(x => x.FieldType.FullName == "System.Object")):
                    return false;
                case 1 when type.Fields[0].FieldType.FullName != "System.Boolean":
                    return false;
            }

            if (type.IsPublic)
                return false;

            var otherMethods = 0;
            foreach (var method in type.Methods.Where(method => method.Name != ".ctor" && method.Name != ".cctor")
                         .Where(method => method != methodDef))
            {
                otherMethods++;
                if (method.Body == null)
                    return false;
                if (method.Body.Instructions.Count > 20)
                    return false;
            }

            return otherMethods <= 8;
        }


        private IContext Context { get; set; }
        private CallCounter _methodCallCounter = new();
        private static readonly List<MethodDef> CallsToRemove = new();
        private static readonly List<MethodDef> MethodsToRemove = new();
        private static readonly List<Resource> ResourcesToRemove = new();
        private static readonly List<ITypeDefOrRef> TypesToRemove = new();
    }
}