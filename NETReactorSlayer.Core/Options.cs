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
using System.IO;
using System.Linq;
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Stages;
using NETReactorSlayer.De4dot.Renamer;

namespace NETReactorSlayer.Core
{
    public class Options : IOptions
    {
        public Options(IReadOnlyList<string> args)
        {
            var path = string.Empty;
            for (var i = 0; i < args.Count; i++)
            {
                var key = args[i];
                if (!key.StartsWith("--"))
                {
                    if (File.Exists(key))
                        path = key;
                    else
                        UnknownArguments.Add(key);
                    continue;
                }

                // "--rename" takes a FLAGS string, optionally followed by a BOOL (the GUI sends "--rename ntmfe False").
                if (key == "--rename")
                {
                    if (i + 1 < args.Count && !args[i + 1].StartsWith("--") && !bool.TryParse(args[i + 1], out _))
                        RenamerFlags = ParseRenamerFlags(args[++i]);
                    if (i + 1 < args.Count && bool.TryParse(args[i + 1], out var renameOn))
                    {
                        i++;
                        SymbolRenamer = renameOn;
                    }

                    continue;
                }

                // "--profile" enables the JSON profile report; it takes an optional output path.
                if (key == "--profile")
                {
                    Profile = true;
                    if (i + 1 < args.Count && !args[i + 1].StartsWith("--"))
                    {
                        if (bool.TryParse(args[i + 1], out var profileOn))
                        {
                            Profile = profileOn;
                            i++;
                        }
                        else
                        {
                            ProfilePath = args[++i];
                        }
                    }

                    continue;
                }

                // Every other switch is a BOOL whose value is optional: a bare flag means True.
                var flag = true;
                if (i + 1 < args.Count && bool.TryParse(args[i + 1], out var parsed))
                {
                    flag = parsed;
                    i++;
                }

                switch (key)
                {
                    case "--dec-methods": MethodDecrypter = flag; break;
                    case "--devirt": CodeVirtualization = flag; break;
                    case "--fix-proxy": ProxyCallFixer = flag; break;
                    case "--dec-strings": StringDecrypter = flag; break;
                    case "--dec-rsrc": ResourceResolver = flag; break;
                    case "--dec-bools": BooleanDecrypter = flag; break;
                    case "--deob-cflow": ControlFlowDeobfuscator = flag; break;
                    case "--deob-tokens": TokenDeobfuscator = flag; break;
                    case "--dump-asm": AssemblyResolver = flag; break;
                    case "--dump-costura": CosturaDumper = flag; break;
                    case "--inline-methods": MethodInliner = flag; break;
                    case "--rem-antis": AntiManipulationPatcher = flag; break;
                    case "--rem-sn": StrongNamePatcher = flag; break;
                    case "--rem-calls": RemoveCallsToObfuscatorTypes = flag; break;
                    case "--rem-junks": RemoveJunks = flag; break;
                    case "--keep-types": KeepObfuscatorTypes = flag; break;
                    case "--preserve-all": PreserveAllMdTokens = flag; break;
                    case "--keep-max-stack": KeepOldMaxStackValue = flag; break;
                    case "--no-pause": NoPause = flag; break;
                    case "--rename-short": RenameShort = flag; break;
                    case "--dont-rename": SymbolRenamer = !flag; break;
                    case "--force-rename": ForceRename = flag; break;
                    case "--static-only": StaticOnly = flag; break;
                    default: UnknownArguments.Add(key); break;
                }
            }

            var enabled = new Dictionary<Type, bool>
            {
                [typeof(CodeVirtualization)] = CodeVirtualization,
                [typeof(MethodDecrypter)] = MethodDecrypter,
                [typeof(ProxyCallFixer)] = ProxyCallFixer,
                [typeof(StringDecrypter)] = StringDecrypter,
                [typeof(ResourceResolver)] = ResourceResolver,
                [typeof(BooleanDecrypter)] = BooleanDecrypter,
                [typeof(ControlFlowDeobfuscator)] = ControlFlowDeobfuscator,
                [typeof(TokenDeobfuscator)] = TokenDeobfuscator,
                [typeof(AssemblyResolver)] = AssemblyResolver,
                [typeof(CosturaDumper)] = CosturaDumper,
                [typeof(MethodInliner)] = MethodInliner,
                [typeof(AntiManipulationPatcher)] = AntiManipulationPatcher,
                [typeof(StrongNamePatcher)] = StrongNamePatcher,
                [typeof(SymbolRenamer)] = SymbolRenamer
            };
            Stages.RemoveAll(stage => enabled.TryGetValue(stage.GetType(), out var on) && !on);

            if (path == string.Empty)
                return;
            SourcePath = Path.GetFullPath(path);
            SourceFileName = Path.GetFileNameWithoutExtension(path);
            SourceFileExt = Path.GetExtension(path);
            SourceDir = Path.GetDirectoryName(SourcePath);
            DestPath = Path.Combine(SourceDir, $"{SourceFileName}_Slayed{SourceFileExt}");
            DestFileName = $"{SourceFileName}_Slayed{SourceFileExt}";
            if (Profile && string.IsNullOrEmpty(ProfilePath))
                ProfilePath = Path.Combine(SourceDir, $"{SourceFileName}_profile.json");
        }

        private static RenamerFlags ParseRenamerFlags(string chars)
        {
            var flags = RenamerFlags.RenameMethodArgs | RenamerFlags.RenameGenericParams;
            foreach (var @char in chars)
                switch (@char)
                {
                    case 'n': flags |= RenamerFlags.RenameNamespaces; break;
                    case 't': flags |= RenamerFlags.RenameTypes; break;
                    case 'm': flags |= RenamerFlags.RenameMethods; break;
                    case 'f': flags |= RenamerFlags.RenameFields; break;
                    case 'p':
                        flags |= RenamerFlags.RenameProperties | RenamerFlags.RestoreProperties |
                                 RenamerFlags.RestorePropertiesFromNames;
                        break;
                    case 'e':
                        flags |= RenamerFlags.RenameEvents | RenamerFlags.RestoreEvents |
                                 RenamerFlags.RestoreEventsFromNames;
                        break;
                }

            return flags;
        }

        public string SourceDir { get; set; }
        public string SourceFileExt { get; set; }
        public string SourceFileName { get; set; }
        public string SourcePath { get; set; }
        public string DestFileName { get; set; }
        public string DestPath { get; set; }
        public bool AntiManipulationPatcher { get; set; } = true;
        public bool AssemblyResolver { get; set; } = true;
        public bool BooleanDecrypter { get; set; } = true;
        public bool ProxyCallFixer { get; set; } = true;
        public bool ControlFlowDeobfuscator { get; set; } = true;
        public bool CosturaDumper { get; set; } = true;
        public bool MethodDecrypter { get; set; } = true;
        public bool CodeVirtualization { get; set; } = true;
        public bool MethodInliner { get; set; } = true;
        public bool RemoveCallsToObfuscatorTypes { get; set; } = true;
        public bool SymbolRenamer { get; set; } = true;
        public bool ResourceResolver { get; set; } = true;
        public bool StringDecrypter { get; set; } = true;
        public bool StrongNamePatcher { get; set; } = true;
        public bool TokenDeobfuscator { get; set; } = true;
        public bool RemoveJunks { get; set; } = true;
        public bool KeepObfuscatorTypes { get; set; }
        public bool KeepOldMaxStackValue { get; set; }
        public bool NoPause { get; set; }
        public bool PreserveAllMdTokens { get; set; }
        public bool RenameShort { get; set; }
        public bool ForceRename { get; set; }
        public bool StaticOnly { get; set; }
        public bool Profile { get; set; }
        public string ProfilePath { get; set; }
        public List<string> UnknownArguments { get; } = new();

        public RenamerFlags RenamerFlags { get; set; } =
            RenamerFlags.RenameNamespaces |
            RenamerFlags.RenameTypes |
            RenamerFlags.RenameEvents |
            RenamerFlags.RenameFields |
            RenamerFlags.RenameMethods |
            RenamerFlags.RenameMethodArgs |
            RenamerFlags.RenameGenericParams |
            RenamerFlags.RestoreEventsFromNames |
            RenamerFlags.RestoreEvents;

        public List<IStage> Stages { get; set; } = new()
        {
            // Devirtualization runs first: it turns NE VM stubs back into ordinary IL so every later
            // pass (string decryption, control flow, cleanup, renaming) sees normal method bodies.
            new CodeVirtualization(),
            new MethodDecrypter(),
            // Runs after MethodDecrypter: the NecroBit restorer reloads the module from the original bytes,
            // which would drop bodies translated earlier.
            new RegisterVmDevirtualizer(),
            new ControlFlowDeobfuscator(),
            new AntiManipulationPatcher(),
            new MethodInliner(),
            new ProxyCallFixer(),
            // Again, for targets whose VM interpreter is itself NecroBit encrypted: the first run sees only
            // encrypted bodies there. Does nothing when the first run already restored the stubs. The
            // interpreter is recognised by its type tokens, so those have to be restored before.
            new TokenDeobfuscator(),
            new CodeVirtualization(),
            // Again, for builds whose arithmetic fields are set by a virtualized initializer. Does nothing when
            // the first run already knew the fields.
            new ControlFlowDeobfuscator(),
            new StringDecrypter(),
            new ResourceResolver(),
            new AssemblyResolver(),
            new CosturaDumper(),
            new BooleanDecrypter(),
            new MethodInliner(), // Fixed12: second pass, booleans expose more outlined methods
            new StrongNamePatcher(),
            new TypeRestorer(),
            new Cleaner(),
            new SymbolRenamer()
        };
    }
}