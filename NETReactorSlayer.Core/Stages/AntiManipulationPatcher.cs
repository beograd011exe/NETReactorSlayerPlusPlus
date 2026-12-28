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

using System.Collections.Generic;
using System.Linq;
using de4dot.blocks;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core.Abstractions;

namespace NETReactorSlayer.Core.Stages
{
    internal class AntiManipulationPatcher : IStage
    {
        public void Run(IContext context)
        {
            Context = context;
            // Snapshot the anti-debugger shape before the anti-tamper initializer sweep: that sweep
            // blanks static parameterless void methods driven by a cctor, and in NE 6.x the
            // Debugger.IsAttached check sits in exactly such a method. Without the snapshot the
            // detector below would report "Couldn't find anti debugger method" even though the
            // check was neutralised one step earlier.
            bool antiDebugPattern = Context.Module.GetTypes()
                .SelectMany(type => type.Methods)
                .Any(IsAntiDebuggerPattern);
            bool antiTamper = false,
                antiDebugger = false;
            foreach (var method in Context.Module.GetTypes()
                         .SelectMany(type => type.Methods.Where(x => x.HasBody && x.Body.HasInstructions)).ToList())
            {
                if (RemoveAntiTamper(method))
                    antiTamper = true;
                else if (RemoveAntiDebugger(method))
                    antiDebugger = true;
                else
                    continue;
                Cleaner.AddCallToBeRemoved(method);
            }

            Context.Info.Profile.AntiTamper = antiTamper;
            Context.Info.Profile.AntiDebug = antiDebugger || antiDebugPattern;
            if (!antiTamper)
                Context.Logger.Warn("Couldn't find anti tamper method.");
            if (!antiDebugger && !antiDebugPattern)
                Context.Logger.Warn("Couldn't find anti debugger method.");
            else if (!antiDebugger)
                Context.Logger.Info("Anti debugger neutralised with runtime initializers.");

            NeutraliseRsaAntiTamper();
        }

        /// <summary>
        /// NET Reactor 7.x with <c>virtualization_protect_other_features</c> moves its anti-tamper check into
        /// the virtualized string decryptor: the check reads the assembly, hashes it and verifies a signature
        /// with <see cref="System.Security.Cryptography.RSACryptoServiceProvider" /> (VerifyHash on the
        /// 7.7.2 samples; VerifyData/VerifySignature are accepted too since they are the same gate in other
        /// builds). The signature is computed over the *unmodified* file, so any edit made by the slayer makes
        /// the check throw from inside the VM (the VM bytecode itself is encrypted and checksummed, so it
        /// cannot be patched statically). The verification is reached through a tiny managed wrapper that the
        /// VM calls as a delegate (Class17 target); rewriting that wrapper to always return 1 disables the
        /// tamper gate without touching the VM. The wrappers are plain IL methods, so they are found by the
        /// verify call they contain.
        /// </summary>
        private void NeutraliseRsaAntiTamper()
        {
            var count = NeutraliseRsaVerify(Context.Module);
            if (count > 0)
            {
                Context.Info.Profile.RsaSignatureCheck = true;
                Context.Logger.Info($"{count} RSA signature check(s) neutralised.");
            }
        }

        private static readonly string[] VerifyMethodNames = { "VerifyHash", "VerifyData", "VerifySignature" };

        private static readonly string[] VerifyTypeNames =
            { "RSACryptoServiceProvider", "DSACryptoServiceProvider" };

        internal static int NeutraliseRsaVerify(ModuleDef module)
        {
            var wrappers = new List<MethodDef>();
            foreach (var method in module.GetTypes()
                         .SelectMany(type => type.Methods.Where(x => x.HasBody && x.Body.HasInstructions)))
            {
                // "return 1" only answers a yes/no question; anything else that verifies is more than a wrapper.
                if (method.ReturnType.ElementType is not (ElementType.Boolean or ElementType.I4 or ElementType.I8))
                    continue;
                if (!method.Body.Instructions.Any(instr =>
                        instr.OpCode.Code is Code.Call or Code.Callvirt &&
                        instr.Operand is IMethod callee &&
                        VerifyMethodNames.Contains(callee.Name.String) &&
                        callee.DeclaringType is { } declaring && VerifyTypeNames.Contains(declaring.Name.String)))
                    continue;
                wrappers.Add(method);
            }

            foreach (var wrapper in wrappers)
            {
                var body = new CilBody { InitLocals = false, MaxStack = 8 };
                body.Instructions.Add(Instruction.Create(OpCodes.Ldc_I4_1));
                if (wrapper.MethodSig is { } sig && sig.RetType.ElementType == ElementType.I8)
                    body.Instructions.Add(Instruction.Create(OpCodes.Conv_I8));
                body.Instructions.Add(Instruction.Create(OpCodes.Ret));
                wrapper.Body = body;
            }

            return wrappers.Count;
        }

        /// <summary>
        /// NET Reactor 6.x splits its anti-manipulation runtime over several parameterless static void entry
        /// points that all live in one type: the licence/tamper *check* (the one carrying the "is tampered"
        /// message) and the native-code *loader* that decrypts and overwrites method bodies.
        /// Blanking only the check is not enough: the loader records absolute RVA/token pairs of the original
        /// file, so running it against a patched assembly writes those bodies to the wrong addresses and the
        /// CLR rejects the result (BadImageFormatException "Bad IL range") during the module initializer.
        /// Every such entry point is therefore neutralised together with the check.
        /// </summary>
        private bool RemoveAntiTamper(MethodDef method)
        {
            // Blanking leaves a lone "ret", which is only valid in a void method.
            if (!method.IsStatic || method.ReturnType.ElementType != ElementType.Void)
                return false;
            if (!DotNetUtils.GetCodeStrings(method).Any(x => x.Contains("is tampered")))
                return false;

            Blank(method);
            Context.Logger.Info("Anti tamper removed.");

            if (method.DeclaringType is { } runtimeType)
            {
                // Only the entry points a type initializer drives are neutralised. The same runtime type also
                // holds ordinary helpers that live code calls on hot paths; blanking those would silently
                // change behaviour, so they are left alone.
                var initializerCallees = CollectStaticConstructorCallees();
                var initializers = runtimeType.Methods
                    .Where(x => x != method && x.HasBody && x.IsStatic && x.MethodSig is { } sig &&
                                sig.Params.Count == 0 && sig.RetType.ElementType == ElementType.Void &&
                                !x.IsStaticConstructor && initializerCallees.Contains(x))
                    .ToList();
                foreach (var initializer in initializers)
                {
                    Blank(initializer);
                    Cleaner.AddCallToBeRemoved(initializer);
                }

                if (initializers.Count > 0)
                {
                    Context.Info.Profile.NativeInitializers += initializers.Count;
                    Context.Logger.Info(
                        $"{initializers.Count} Native-code initializer(s) neutralised in {runtimeType.Name}.");
                }
            }

            return true;
        }

        private HashSet<MethodDef> CollectStaticConstructorCallees()
        {
            var callees = new HashSet<MethodDef>();
            foreach (var type in Context.Module.GetTypes())
            {
                var cctor = type.FindStaticConstructor();
                if (cctor?.HasBody != true || !cctor.Body.HasInstructions)
                    continue;
                foreach (var instr in cctor.Body.Instructions)
                    if (instr.OpCode.Code == Code.Call && instr.Operand is MethodDef callee && callee.IsStatic)
                        callees.Add(callee);
            }

            return callees;
        }

        private static void Blank(MethodDef method)
        {
            var body = new CilBody();
            body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            method.Body = body;
        }

        private bool RemoveAntiDebugger(MethodDef method)
        {
            if (!IsAntiDebuggerPattern(method))
                return false;

            Blank(method);
            Context.Logger.Info("Anti debugger removed.");
            return true;
        }

        private static bool IsAntiDebuggerPattern(MethodDef method)
        {
            if (!method.IsStatic || !method.HasBody || !method.Body.HasInstructions ||
                method.ReturnType.ElementType != ElementType.Void)
                return false;
            var instrs = method.Body.Instructions;
            bool checksDebugger = instrs.Any(instr =>
                instr.OpCode.Code is Code.Call or Code.Callvirt &&
                instr.Operand is IMethod callee && callee.Name.String == "get_IsAttached" &&
                callee.DeclaringType is { } declaring && declaring.Name.String == "Debugger");
            if (!checksDebugger)
                return false;
            return DotNetUtils.GetCodeStrings(method).Any(x => x.Contains("Debugger Detected")) ||
                   instrs.Any(instr => instr.OpCode.Code == Code.Throw);
        }


        private IContext Context { get; set; }
    }
}
