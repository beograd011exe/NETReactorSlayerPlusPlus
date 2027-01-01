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
using System.Diagnostics;
using System.IO;
using System.Reflection;
using dnlib.DotNet;
using dnlib.DotNet.Writer;
using dnlib.PE;
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Helper;
using ILogger = NETReactorSlayer.Core.Abstractions.ILogger;

namespace NETReactorSlayer.Core
{
    public class Context : IContext
    {
        public Context(IOptions options, ILogger logger)
        {
            Options = options;
            Logger = logger;
        }

        public bool Load()
        {
            if (string.IsNullOrEmpty(Options.SourcePath))
            {
                Logger.Error("No input files specified.\r\n");
                Logger.PrintUsage();
                return false;
            }

            Logger.Info($"{Options.Stages.Count} stages enabled...");
            var originalPath = Options.SourcePath;

            try
            {
                ModuleContext = GetModuleContext();
                AssemblyModule = new AssemblyModule(Options.SourcePath, ModuleContext);
                Module = AssemblyModule.Load();
                ModuleBytes = DeobUtils.ReadModule(Module);
                PeImage = new MyPeImage(ModuleBytes);
            }
            catch (Exception loadException)
            {
                try
                {
                    var unpacked = new NativeUnpacker(new PEImage(Options.SourcePath)).Unpack();
                    if (unpacked == null)
                        throw;
                    Options.SourcePath = Path.Combine(Options.SourceDir, "PEImage.tmp");
                    File.WriteAllBytes(Options.SourcePath, unpacked);

                    AssemblyModule = new AssemblyModule(Options.SourcePath, ModuleContext);
                    Module = AssemblyModule.Load(unpacked);
                    PeImage = new MyPeImage(unpacked);
                    Info.NativeStub = true;
                    ModuleBytes = DeobUtils.ReadModule(Module);

                    Process.Start(new ProcessStartInfo(Process.GetCurrentProcess().MainModule?.FileName,
                            $"--del-temp {Process.GetCurrentProcess().Id} \"{Options.SourcePath}\"")
                        { WindowStyle = ProcessWindowStyle.Hidden });

                    Logger.Info("Native stub unpacked.");
                }
                catch (Exception unpackException)
                {
                    Logger.Error($"Failed to load assembly ({loadException.GetType().Name}): {loadException.Message}. " +
                                 $"Native unpack fallback failed ({unpackException.GetType().Name}): {unpackException.Message}");
                    return false;
                }
            }

            Info.UsesReflection = LoadAssembly();
            FillProfile(originalPath);

            return true;
        }

        private void FillProfile(string originalPath)
        {
            try
            {
                var profile = Info.Profile;
                profile.TargetPath = originalPath;
                profile.TargetFileName = Path.GetFileName(originalPath);
                profile.StaticOnly = Options.StaticOnly;
                profile.NativeStub = Info.NativeStub;
                if (File.Exists(originalPath))
                {
                    var bytes = File.ReadAllBytes(originalPath);
                    profile.TargetSize = bytes.LongLength;
                    profile.FillTargetHash(bytes);
                }
            }
            catch
            {
                // profiling is best-effort and must never break loading
            }
        }

        public bool Save()
        {
            try
            {
                ModuleWriterOptionsBase writer;
                if (Module.IsILOnly)
                    writer = new ModuleWriterOptions(Module);
                else
                    writer = new NativeModuleWriterOptions(Module, false);

                writer.Logger = DummyLogger.NoThrowInstance;
                if (Options.PreserveAllMdTokens)
                    writer.MetadataOptions.Flags |= MetadataFlags.PreserveAll;
                if (Options.KeepOldMaxStackValue)
                    writer.MetadataOptions.Flags |= MetadataFlags.KeepOldMaxStack;

                if (Module.IsILOnly)
                    Module.Write(Options.DestPath, (ModuleWriterOptions)writer);
                else
                    Module.NativeWrite(Options.DestPath, (NativeModuleWriterOptions)writer);

                try
                {
                    Module?.Dispose();
                    PeImage?.Dispose();
                }
                catch { }

                Logger.Info("Saved to: " + Options.DestFileName);
                return true;
            }
            catch (Exception ex)
            {
                Logger.Error($"Failed to write output '{Options.DestPath}' ({ex.GetType().Name}): {ex.Message}");
                return false;
            }
        }

        private bool LoadAssembly()
        {
            if (Options.StaticOnly)
            {
                Logger.Info("Static-only mode: target code will not be loaded or executed.");
                return false;
            }

            // Loading the target lets StringDecrypter / ControlFlowDeobfuscator fall back to running its code
            // (MethodInfo.Invoke, FieldInfo.GetValue -> type initializers). Use --static-only on hostile samples.
            try
            {
                Assembly = Assembly.UnsafeLoadFrom(Options.SourcePath);
                WindowsDesktopResolver.Register();
                return true;
            }
            catch (Exception ex)
            {
                var hint = ex is BadImageFormatException
                    ? " Bitness or runtime mismatch: try the x64 CLI, or the net48 build for .NET Framework targets."
                    : string.Empty;
                Logger.Warn($"Couldn't load assembly using reflection ({ex.GetType().Name}: {ex.Message}). " +
                            $"Dynamic fallbacks disabled.{hint}");
                return false;
            }
        }

        private static ModuleContext GetModuleContext()
        {
            var moduleContext = new ModuleContext();
            var assemblyResolver = new AssemblyResolver(moduleContext);
            var resolver = new Resolver(assemblyResolver);
            moduleContext.AssemblyResolver = assemblyResolver;
            moduleContext.Resolver = resolver;
            assemblyResolver.DefaultModuleContext = moduleContext;
            return moduleContext;
        }

        public IOptions Options { get; }
        public IInfo Info { get; } = new Info();
        public ILogger Logger { get; }
        public Assembly Assembly { get; set; }
        public AssemblyModule AssemblyModule { get; set; }
        public ModuleDefMD Module { get; set; }
        public ModuleContext ModuleContext { get; set; }
        public MyPeImage PeImage { get; set; }
        public byte[] ModuleBytes { get; set; }
    }
}