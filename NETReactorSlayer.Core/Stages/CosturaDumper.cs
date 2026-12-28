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
using System.IO;
using System.IO.Compression;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Helper;

namespace NETReactorSlayer.Core.Stages
{
    internal class CosturaDumper : IStage
    {
        public void Run(IContext context)
        {
            long count = 0;
            var failed = false;
            Resource metadata = null;
            foreach (var resource in context.Module.Resources.OfType<EmbeddedResource>())
            {
                if (resource.Name == "costura.metadata")
                {
                    metadata = resource;
                    continue;
                }

                if (!resource.Name.StartsWith("costura.") || !resource.Name.EndsWith(".compressed"))
                    continue;
                byte[] data;
                try
                {
                    using var deflateStream =
                        new DeflateStream(resource.CreateReader().AsStream(), CompressionMode.Decompress);
                    using var memoryStream = new MemoryStream();
                    deflateStream.CopyTo(memoryStream);
                    data = memoryStream.ToArray();
                }
                catch
                {
                    failed = true;
                    continue;
                }

                var name = resource.Name.Replace(".compressed", "").Replace("costura.", "");
                if (!DeobUtils.DumpAssembly(context.Options.SourceDir, data, name))
                {
                    failed = true;
                    continue;
                }

                Cleaner.AddResourceToBeRemoved(resource);
                count++;
            }

            if (failed)
                context.Logger.Warn("Some Costura.Fody resources could not be dumped; they and the loader were kept.");
            else
            {
                Cleaner.AddResourceToBeRemoved(metadata);
                foreach (var instruction in context.Module.GlobalType?.FindStaticConstructor()?.Body?.Instructions
                             .Where(x => x.Operand is IMethod method &&
                                         method.FullName.Contains("Costura.AssemblyLoader::Attach()"))
                             .ToList() ?? new List<Instruction>())
                {
                    instruction.OpCode = OpCodes.Nop;
                    instruction.Operand = null;
                }
            }

            if (count > 0)
                context.Logger.Info(count + " Embedded assemblies dumped (Costura.Fody).");
        }
    }
}
