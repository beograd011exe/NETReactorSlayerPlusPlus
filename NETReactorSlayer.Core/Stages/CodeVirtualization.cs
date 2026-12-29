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
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Helper;
using NETReactorSlayer.Core.Virtualization;

namespace NETReactorSlayer.Core.Stages
{
    /// <summary>
    ///     Recovers methods that NET Reactor replaced with calls into its code-virtualization VM.
    ///     The real bodies live as bytecode in an embedded "VM module" resource; this stage parses that
    ///     module, translates every VM method back to IL and swaps the stub bodies for the restored ones.
    /// </summary>
    internal class CodeVirtualization : IStage
    {
        /// <summary>Number of stubs successfully rewritten (reported after all stages have run).</summary>
        public static int RestoredMethods { get; private set; }

        /// <summary>Number of stubs that could not be translated.</summary>
        public static int FailedMethods { get; private set; }

        public void Run(IContext context)
        {
            Context = context;
            try
            {
                RunInternal();
            }
            catch (Exception ex)
            {
                context.Logger.Error($"Devirtualization failed ({ex.GetType().Name}): {ex.Message}");
            }
        }

        private void RunInternal()
        {
            if (Context.Info.Profile.StackVmMethodsRestored > 0)
                return;
            if (!CodeVirtualizationUtils.Detect(Context))
                return;

            var entry = CodeVirtualizationUtils.FindVmEntry(Context);
            if (entry == null)
            {
                Context.Logger.Warn("Code virtualization detected but the VM entry method was not found.");
                return;
            }

            var stubs = CodeVirtualizationUtils.GetVirtualizedStubs(Context, entry);
            if (stubs.Count == 0)
            {
                Context.Logger.Warn("Code virtualization detected but no virtualized stubs were found.");
                return;
            }

            var vm = FindVmModule(entry, stubs);
            if (vm == null)
            {
                Context.Logger.Warn("Could not locate a parsable VM module resource; virtualized methods were left as stubs.");
                return;
            }

            Context.Logger.Info($"VM module found: {VmResourceName} ({vm.Methods.Count} method(s), " +
                                $"{vm.OpCount} opcodes, {vm.Strings.Count} pooled string(s)).");

            if (vm.ShuffledOpcodes)
            {
                var map = VmOpcodeMapper.Build(Context.Module);
                if (map == null)
                {
                    Context.Logger.Warn("The VM uses build specific opcode numbers and its interpreter was not found; " +
                                        "virtualized methods were left as stubs.");
                    return;
                }

                vm.Remap(map);
                Context.Logger.Info($"VM opcode numbers are specific to this build: {map.Count} handlers identified.");
            }

            var devirtualizer = new VmDevirtualizer(Context.Module, vm);
            var restored = 0;
            var failed = new List<string>();

            foreach (var stub in stubs.OrderBy(x => x.Value))
                try
                {
                    // Each VM method names the method it belongs to, and the interpreter relies on that token. The
                    // index read from the stub is a guess: the constant before the call may be an argument's.
                    var token = stub.Key.MDToken.ToInt32();
                    var index = vm.Methods.FindIndex(x => x.Token == token);
                    if (index < 0)
                        throw new VirtualizationException("the VM module has no method with this token");
                    var body = devirtualizer.Translate(index, stub.Key);
                    stub.Key.FreeMethodBody();
                    stub.Key.Body = body;
                    SimpleDeobfuscator.Forget(stub.Key);
                    restored++;
                }
                catch (Exception ex)
                {
                    failed.Add($"0x{stub.Key.MDToken.Raw:X8} vm#{stub.Value}: {ex.Message}");
                }

            if (restored > 0)
                Context.Logger.Info($"{restored} virtualized method(s) devirtualized.");
            RestoredMethods = restored;
            FailedMethods = failed.Count;
            Context.Info.Profile.StackVmDetected = true;
            Context.Info.Profile.StackVmMethodsRestored = restored;
            if (failed.Count > 0)
            {
                Context.Logger.Warn($"{failed.Count} virtualized method(s) could not be devirtualized:");
                foreach (var line in failed.Take(5))
                    Context.Logger.Warn("  " + line);
            }

            // With the initialisers restored to IL, the VM-built string pool can be rebuilt statically
            // and every read inlined, which is what the ordinary string decrypter cannot see.
            if (restored > 0)
                RecoverStrings();
        }

        private void RecoverStrings()
        {
            try
            {
                var recovery = new VmStringRecovery(Context.Module);
                recovery.Run();
                foreach (var line in recovery.Diagnostics)
                    Context.Logger.Info(line);
                if (recovery.Inlined == 0)
                    return;
                Context.Logger.Info($"{recovery.Inlined} VM string(s) inlined.");
                Context.Info.Profile.StringEncryption = true;
                Context.Info.Profile.StringsDecrypted += recovery.Inlined;
                if (recovery.Unresolved > 0)
                    return;
                Cleaner.AddMethodToBeRemoved(recovery.Reader);
                Cleaner.AddResourceToBeRemoved(recovery.PoolResource);
            }
            catch (Exception ex)
            {
                Context.Logger.Warn($"VM string recovery failed ({ex.GetType().Name}): {ex.Message}");
            }
        }

        /// <summary>
        ///     Finds the embedded VM module. The resource name is usually referenced by the dispatcher's
        ///     resource loader, so names seen in the VM entry's call graph are tried first; every remaining
        ///     embedded resource is then parsed as a fallback (the format validation is strict enough that a
        ///     false positive is very unlikely).
        /// </summary>
        private VmModule FindVmModule(MethodDef entry, IReadOnlyList<KeyValuePair<MethodDef, int>> stubs)
        {
            var candidates = new List<string>();
            try
            {
                foreach (var method in CodeVirtualizationUtils.GetCallGraph(entry, 3))
                foreach (var name in DotNetUtils.GetCodeStrings(method))
                    if (Context.Module.Resources.Any(x => x.Name == name) && !candidates.Contains(name))
                        candidates.Add(name);
            }
            catch { }

            // The module's method tokens must resolve inside this module, which is a strong signature.
            var stubTokens = new HashSet<int>(stubs.Select(x => x.Key.MDToken.ToInt32()));

            foreach (var resource in OrderedResources(candidates))
            {
                if (resource is not EmbeddedResource embedded)
                    continue;

                byte[] data;
                try
                {
                    var reader = embedded.CreateReader();
                    // A VM module is small; skip anything huge so a big unrelated resource is not read.
                    if (reader.Length <= 0 || reader.Length > 64 * 1024 * 1024)
                        continue;
                    data = reader.ReadBytes((int)reader.Length);
                }
                catch
                {
                    continue;
                }

                if (!VmModule.TryParse(data, out var vm, out _))
                    continue;

                var resolved = vm.Methods.Count(x => Context.Module.ResolveToken((uint)x.Token) is MethodDef);
                if (resolved == 0)
                    continue;

                var hits = vm.Methods.Count(x => stubTokens.Contains(x.Token));
                if (hits == 0 && !candidates.Contains(resource.Name.String))
                    continue;

                VmResourceName = resource.Name.String;
                return vm;
            }

            return null;
        }

        private IEnumerable<Resource> OrderedResources(IReadOnlyList<string> preferred)
        {
            foreach (var name in preferred)
            {
                var resource = Context.Module.Resources.FirstOrDefault(x => x.Name == name);
                if (resource != null)
                    yield return resource;
            }

            foreach (var resource in Context.Module.Resources)
                if (!preferred.Contains(resource.Name.String))
                    yield return resource;
        }

        private IContext Context { get; set; }

        private string VmResourceName { get; set; } = "?";
    }
}
