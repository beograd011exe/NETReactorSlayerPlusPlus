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
using System.Reflection;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Helper;

namespace NETReactorSlayer.Core.Stages
{
    internal class ControlFlowDeobfuscator : IStage
    {
        public void Run(IContext context)
        {
            Context = context;
            if (_hasRun && !(_fieldsMissing && CodeVirtualization.RestoredMethods > 0))
                return;
            _hasRun = true;
            if (_fields.Count == 0)
                Initialize();
            long count = 0;
            foreach (var method in Context.Module.GetTypes().SelectMany(type =>
                         (from x in type.Methods where x.HasBody && x.Body.HasInstructions select x)
                         .ToArray()))
            {
                SimpleDeobfuscator.Deobfuscate(method);
                count += Arithmetic(method);
                SimpleDeobfuscator.DeobfuscateBlocks(method);
            }

            // Fixed12 passes (made conservative in ConstantPropagation): opaque constant calls,
            // single-assignment int locals and state variables, then fold the branches they decide.
            // NET Reactor 6.x keeps its dispatcher state behind a stack address, which every plain state pass
            // skips; normalise those locals first so de4dot's switch deobfuscator can see them at all.
            long normalized = 0;
            var methods = Context.Module.GetTypes().SelectMany(type =>
                (from x in type.Methods where x.HasBody && x.Body.HasInstructions select x).ToArray()).ToArray();
            foreach (var method in methods)
                try
                {
                    normalized += AddressStateNormalizer.Normalize(method);
                }
                catch { }

            long folded = 0;
            long cflowRounds = 0;
            foreach (var method in methods)
                try
                {
                    // Iterate to a fixpoint: folding a state load to a constant lets de4dot delete the dead
                    // dispatcher block it guarded, which exposes the next state load, and so on. NE flattening
                    // needs several rounds; one pass only peels the outer layer. Capped so a stuck method can't spin.
                    for (var round = 0; round < 16; round++)
                    {
                        // NET Reactor 7.x seeds the dispatcher state from an argument-based opaque predicate and
                        // masks it with per-block arithmetic; fold that first so the state becomes constant and the
                        // inline passes below can see it.
                        var changed = ConstantPropagation.NeutralizeFlatteningBase(method) +
                                      ArithmeticFolder.Fold(method) +
                                      ConstantPropagation.PropagateLocalCopies(method) +
                                      ConstantPropagation.InlineConstantCalls(method) +
                                      ConstantPropagation.InlineSingleAssignedInts(method) +
                                      ConstantPropagation.InlineStateLocals(method);
                        ConstantPropagation.FoldKnownStateJumps(method);
                        var before = method.Body.Instructions.Count;
                        cflowRounds += SimpleDeobfuscator.DeobfuscateCflowLoop(method);
                        folded += changed;
                        // Stop when nothing was folded and de4dot removed no instructions this round.
                        if (changed == 0 && method.Body.Instructions.Count == before)
                            break;
                    }
                }
                catch { }

            if (count > 0 || normalized > 0 || folded > 0 || cflowRounds > 0)
                Context.Info.Profile.ControlFlowObfuscation = true;
            if (normalized > 0)
                Context.Logger.Info(normalized + " Address-taken state locals normalised.");

            if (folded > 0)
                Context.Logger.Info(folded + " Constant locals/calls propagated.");

            if (count > 0)
                Context.Logger.Info(count + " Equations resolved.");
            else if (normalized == 0 && cflowRounds == 0)
                Context.Logger.Warn(
                    "Couldn't find any equation to resolve.");
        }

        private void Initialize()
        {
            FindFieldsStatically();
            if (_fields.Count < 1)
                FindFieldsDynamically();
            _fieldsMissing = _fields.Count < 1;
        }

        // NE names the holder "<Module>{guid}". It usually has 100+ fields, but only as many as the target needs
        // (6.5 emitted 27 for a 110 MB app), so the count decides only when the name was changed.
        internal static bool IsArithmeticFieldHolder(TypeDef type)
        {
            if (!type.IsSealed || !type.HasFields)
                return false;
            var count = type.Fields.Count(f =>
                f.FieldType.FullName == "System.Int32" && f.IsAssembly && !f.HasConstant);
            return count >= (type.Name.StartsWith("<Module>{") ? 1 : 100);
        }

        private void FindFieldsStatically()
        {
            TypeDef typeDef = null;
            foreach (var type in Context.Module.GetTypes().Where(
                         IsArithmeticFieldHolder))
            {
                _fields.Clear();
                foreach (var method in type.Methods.Where(x =>
                             x.IsStatic && x.IsAssembly && x.HasBody && x.Body.HasInstructions))
                {
                    SimpleDeobfuscator.Deobfuscate(method);
                    for (var i = 0; i < method.Body.Instructions.Count; i++)
                        if ((method.Body.Instructions[i].IsLdcI4() &&
                             (i + 1 < method.Body.Instructions.Count ? method.Body.Instructions[i + 1] : null)
                             ?.OpCode ==
                             OpCodes.Stsfld) ||
                            (method.Body.Instructions[i].IsLdcI4() &&
                             (i + 1 < method.Body.Instructions.Count ? method.Body.Instructions[i + 1] : null)
                             ?.OpCode ==
                             OpCodes.Stfld &&
                             (i - 1 < method.Body.Instructions.Count ? method.Body.Instructions[i - 1] : null)
                             ?.OpCode ==
                             OpCodes.Ldsfld))
                        {
                            var key = (IField)(i + 1 < method.Body.Instructions.Count
                                ? method.Body.Instructions[i + 1]
                                : null)?.Operand;
                            var value = method.Body.Instructions[i].GetLdcI4Value();
                            if (key != null && !_fields.ContainsKey(key))
                                _fields.Add(key, value);
                            else if (key != null)
                                _fields[key] = value;
                        }

                    if (_fields.Count != 0)
                        typeDef = type;
                    goto Continue;
                }
            }

            Continue:
            if (typeDef != null)
                Cleaner.AddTypeToBeRemoved(typeDef);
        }

        private void FindFieldsDynamically()
        {
            TypeDef typeDef = null;
            foreach (var type in Context.Module.GetTypes().Where(
                         IsArithmeticFieldHolder))
            {
                if ((Context.Info.NativeStub && Context.Info.NecroBit)
                    || !Context.Info.UsesReflection)
                {
                    Context.Logger.Warn("Couldn't resolve arithmetic fields.");
                    return;
                }

                _fields.Clear();

                if (type.Fields.Where(x => x.FieldType.FullName == "System.Int32").All(x => x.IsStatic))
                    foreach (var field in type.Fields.Where(x => x.FieldType.FullName == "System.Int32"))
                        try
                        {
                            var obj = Context.Assembly.ManifestModule.ResolveField((int)field.MDToken.Raw)
                                .GetValue(null);
                            if (obj == null || !int.TryParse(obj.ToString(), out var value))
                                continue;
                            if (!_fields.ContainsKey(field))
                                _fields.Add(field, value);
                            else
                                _fields[field] = value;
                        }
                        catch { }
                else if (type.Fields.Where(x => x.FieldType.FullName == "System.Int32").All(x => !x.IsStatic))
                    foreach (var instances in type.Fields.Where(x => x.FieldType.ToTypeDefOrRef().Equals(type)))
                        try
                        {
                            var instance = Context.Assembly.ManifestModule.ResolveField((int)instances.MDToken.Raw)
                                .GetValue(null);
                            if (instance == null)
                                continue;

                            var runtimeFields = instance.GetType().GetRuntimeFields().ToList();
                            if (runtimeFields.All(x => x.FieldType != typeof(int)))
                                continue;

                            foreach (var runtimeField in runtimeFields.Where(x => x.FieldType == typeof(int)))
                            {
                                var field = type.Fields.FirstOrDefault(x =>
                                    x.MDToken.ToInt32().Equals(runtimeField.MetadataToken));
                                if (field == null)
                                    continue;
                                if (runtimeField.GetValue(instance) is not int value)
                                    continue;
                                if (!_fields.ContainsKey(field))
                                    _fields.Add(field, value);
                                else
                                    _fields[field] = value;
                            }

                            break;
                        }
                        catch { }

                if (_fields.Count == 0)
                    continue;
                typeDef = type;
                break;
            }

            if (_fields.All(x => x.Value == 0))
            {
                _fields.Clear();
                return;
            }

            if (typeDef != null)
                Cleaner.AddTypeToBeRemoved(typeDef);
        }

        private long Arithmetic(MethodDef method)
        {
            long count = 0;
            for (var i = 0; i < method.Body.Instructions.Count; i++)
                try
                {
                    if ((method.Body.Instructions[i].OpCode != OpCodes.Ldsfld &&
                         method.Body.Instructions[i].OpCode != OpCodes.Ldfld) ||
                        method.Body.Instructions[i].Operand is not IField ||
                        !_fields.TryGetValue((IField)method.Body.Instructions[i].Operand, out var value) ||
                        method.DeclaringType == _fields.First().Key.DeclaringType)
                        continue;
                    if (method.Body.Instructions[i].OpCode == OpCodes.Ldfld &&
                        method.Body.Instructions[i - 1].OpCode == OpCodes.Ldsfld)
                        method.Body.Instructions[i - 1].OpCode = OpCodes.Nop;
                    // In place: a branch may point at this very instruction.
                    method.Body.Instructions[i].OpCode = OpCodes.Ldc_I4;
                    method.Body.Instructions[i].Operand = value;
                    count++;
                }
                catch { }

            return count;
        }


        private IContext Context { get; set; }
        private readonly Dictionary<IField, int> _fields = new();
        private static bool _hasRun, _fieldsMissing;
    }
}
