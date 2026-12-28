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
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using NETReactorSlayer.Core.Abstractions;
using NETReactorSlayer.Core.Helper;
using NETReactorSlayer.Core.Stages;

namespace NETReactorSlayer.Core
{
    public class Program
    {
        public static void Main(string[] args)
        {
            if (!CheckArguments(args))
                return;

            Console.Title = ".NET Reactor Slayer";
            Console.OutputEncoding = Encoding.UTF8;
            Console.BackgroundColor = ConsoleColor.Black;
            Console.ForegroundColor = ConsoleColor.White;

            IOptions options = new Options(args);
            IContext context = new Context(options, new Logger());

            try
            {
                Console.Clear();
                context.Logger.PrintLogo();
            }
            catch { }

            foreach (var unknown in options.UnknownArguments)
                context.Logger.Warn($"Unknown argument ignored: {unknown}");

            // Exit codes: 0 = ok, 1 = load/save failed, 2 = no input (usage).
            if (!context.Load())
                Environment.ExitCode = string.IsNullOrEmpty(options.SourcePath) ? 2 : 1;
            else
            {
                DeobfuscateBegin(context);
                if (!DeobfuscateEnd(context))
                    Environment.ExitCode = 1;
            }

            if (context.Options.NoPause)
                return;

            Console.WriteLine("\r\n  Press any key to exit . . .");
            if (!Console.IsInputRedirected)
                Console.ReadKey();
        }

        private static bool CheckArguments(IReadOnlyList<string> args)
        {
            if (args.Count != 3 || args[0] != "--del-temp" ||
                !int.TryParse(args[1], out var id) || !File.Exists(args[2]))
                return true;

            try
            {
                if (Process.GetProcessById(id) is { } process)
                {
                    process.WaitForExit();
                    while (File.Exists(args[2]))
                    {
                        try { File.Delete(args[2]); }
                        catch { }

                        Thread.Sleep(1000);
                    }

                    Process.GetCurrentProcess().Kill();
                    return false;
                }
            }
            catch { }

            return true;
        }

        private static void DeobfuscateBegin(IContext context)
        {
            const int maxStackSize = 1024 * 1024 * 64;
            foreach (var thread in context.Options.Stages.Select(deobfuscatorStage => new Thread(() =>
                     {
                         try { deobfuscatorStage.Run(context); }
                         catch (Exception ex)
                         {
                             context.Logger.Error($"{deobfuscatorStage.GetType().Name} failed ({ex.GetType().Name}): {ex.Message}");
                         }
                     }, maxStackSize)))
            {
                thread.Start();
                thread.Join();
            }
        }

        private static bool DeobfuscateEnd(IContext context)
        {
            if (context.Options.Stages.Any(x => x.GetType().Name.Equals(nameof(MethodInliner))))
                if (MethodInliner.InlinedMethods > 0)
                    context.Logger.Info(MethodInliner.InlinedMethods + " Methods inlined.");
                else
                    context.Logger.Warn("Couldn't find any outline method.");

            if (CodeVirtualizationUtils.Detect(context))
            {
                // The dispatcher still exists after devirtualization, so report what is left, not what was found.
                var remaining = ReportVirtualizedMethods(context);
                if (remaining > 0)
                    context.Logger.Warn(
                        "WARNING: CODE VIRTUALIZATION HAS BEEN DETECTED, INCOMPLETE DEOBFUSCATION OF THE ASSEMBLY MAY RESULT.");
                else if (CodeVirtualization.RestoredMethods > 0)
                    context.Logger.Info(
                        $"Code virtualization present: {CodeVirtualization.RestoredMethods} virtualized method(s) were restored.");
            }

            WriteProfileReport(context);
            return context.Save();
        }

        /// <summary>
        ///     Logs the detected version / protection profile and, when <c>--profile</c> was given, writes the
        ///     JSON report. Best-effort: profiling must never fail the run.
        /// </summary>
        private static void WriteProfileReport(IContext context)
        {
            try
            {
                var profile = context.Info.Profile;
                context.Logger.Info("Target profile: " + profile.Describe());
                if (!context.Options.Profile || string.IsNullOrEmpty(context.Options.ProfilePath))
                    return;
                File.WriteAllText(context.Options.ProfilePath, profile.ToJson());
                context.Logger.Info("Profile report saved to: " + context.Options.ProfilePath);
            }
            catch (Exception ex)
            {
                context.Logger.Warn($"Couldn't write profile report ({ex.GetType().Name}): {ex.Message}");
            }
        }

        // Inventory the methods whose bodies are still virtualized (thin stubs into NE's VM dispatcher), so the
        // user knows exactly what the slayer could not recover and where to focus manual analysis.
        // Returns how many stubs are left.
        private static int ReportVirtualizedMethods(IContext context)
        {
            try
            {
                var vmEntry = CodeVirtualizationUtils.FindVmEntry(context);
                var stubs = CodeVirtualizationUtils.GetVirtualizedStubs(context, vmEntry);
                if (stubs.Count == 0)
                    return 0;

                context.Logger.Warn($"{stubs.Count} method(s) remain virtualized (bodies run inside the VM):");
                foreach (var stub in stubs.Take(10))
                    context.Logger.Warn(
                        $"  0x{stub.Key.MDToken.Raw:X8} vm#{stub.Value,-4} {stub.Key.FullName}");
                if (stubs.Count > 10)
                    context.Logger.Warn($"  ... and {stubs.Count - 10} more");

                var lines = stubs
                    .OrderBy(x => x.Value)
                    .Select(x => $"0x{x.Key.MDToken.Raw:X8}\tvm#{x.Value}\t{x.Key.FullName}");
                var path = System.IO.Path.Combine(context.Options.SourceDir,
                    context.Options.SourceFileName + "_virtualized.txt");
                System.IO.File.WriteAllLines(path, lines);
                context.Logger.Info("Virtualized-method list saved to: " + System.IO.Path.GetFileName(path));
                return stubs.Count;
            }
            catch
            {
                return 0;
            }
        }
    }
}
