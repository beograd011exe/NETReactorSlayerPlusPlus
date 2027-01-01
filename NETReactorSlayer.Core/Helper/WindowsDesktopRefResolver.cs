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
using System.Reflection;
using dnlib.DotNet;

namespace NETReactorSlayer.Core.Helper
{
    /// <summary>
    ///     WPF and WinForms targets resolve framework types (the entry point, the application class chain)
    ///     through the Windows Desktop framework: PresentationFramework, PresentationCore, WindowsBase and
    ///     System.Xaml. When the tool runs target code inside its own process (dynamic string decryption
    ///     and other reflection fallbacks), those assemblies must be resolvable even though this tool is a
    ///     plain console application that only references the base runtime.
    ///     The reference assemblies shipped in the "winref" folder next to the executable are enough,
    ///     because the decrypter code only needs their metadata (type resolution), never their bodies:
    ///     they are loaded with the ReferenceAssemblyAttribute removed (the runtime refuses reference
    ///     assemblies otherwise) and without a load context, which skips strong name checks. On Windows
    ///     the installed Microsoft.WindowsDesktop.App shared framework is tried first.
    /// </summary>
    internal static class WindowsDesktopResolver
    {
        private static readonly string[] DesktopAssemblyNames =
        {
            "PresentationFramework", "PresentationCore", "WindowsBase", "System.Xaml",
            "System.Windows.Controls.Ribbon", "System.Windows.Presentation", "System.Printing",
            "System.Windows.Forms", "System.Drawing", "Accessibility",
            "UIAutomationClient", "UIAutomationTypes", "UIAutomationProvider",
            "System.Configuration.ConfigurationManager"
        };

        private static readonly object LoadLock = new();
        private static string _patchedCacheDirectory;

        public static void Register() =>
            AppDomain.CurrentDomain.AssemblyResolve += OnAssemblyResolve;

        private static Assembly OnAssemblyResolve(object sender, ResolveEventArgs args)
        {
            try
            {
                var name = new AssemblyName(args.Name).Name;
                if (string.IsNullOrEmpty(name) || !DesktopAssemblyNames.Contains(name))
                    return null;

                // The real shared desktop framework, when running on Windows with the desktop runtime.
                var frameworkFile = FindInDesktopFramework(name);
                if (frameworkFile != null)
                    return LoadWithoutLoadContext(frameworkFile);

                // Reference assemblies shipped with the tool ("winref" next to the executable).
                var winref = Path.Combine(AppContext.BaseDirectory, "winref", name + ".dll");
                if (File.Exists(winref))
                    return LoadWithoutLoadContext(winref);
            }
            catch
            {
                // Best effort: an unresolved assembly keeps the original error path (the failure is
                // reported by the caller with the binder's own exception).
            }
            return null;
        }

        private static string FindInDesktopFramework(string name)
        {
            foreach (var shared in GetDesktopFrameworkRoots())
            {
                if (!Directory.Exists(shared))
                    continue;
                var dir = Directory.GetDirectories(shared)
                    .Select(path => new { Path = path, Version = Version.TryParse(Path.GetFileName(path), out var v) ? v : null })
                    .Where(x => x.Version != null)
                    .OrderByDescending(x => x.Version)
                    .FirstOrDefault();
                if (dir == null)
                    continue;
                var file = Path.Combine(dir.Path, name + ".dll");
                if (File.Exists(file))
                    return file;
            }
            return null;
        }

        private static IEnumerable<string> GetDesktopFrameworkRoots()
        {
            // The runtime lives in <dotnet>/shared/Microsoft.NETCore.App/<version>/, which locates the
            // shared folder for both the apphost executable and the "dotnet" host.
            var coreLib = typeof(object).Assembly.Location;
            if (!string.IsNullOrEmpty(coreLib))
            {
                var shared = Path.GetDirectoryName(Path.GetDirectoryName(Path.GetDirectoryName(coreLib)));
                if (!string.IsNullOrEmpty(shared))
                    yield return Path.Combine(shared, "Microsoft.WindowsDesktop.App");
            }

            // Fallback: a dotnet root next to the executable (for example the "dotnet" host itself).
            var dotnetRoot = Path.GetDirectoryName(Process.GetCurrentProcess().MainModule?.FileName);
            if (!string.IsNullOrEmpty(dotnetRoot))
                yield return Path.Combine(dotnetRoot, "shared", "Microsoft.WindowsDesktop.App");
        }

        /// <summary>
        ///     Loads without a load context (Assembly.Load(byte[])), which skips strong name validation and
        ///     the framework-name redirection that fails outside the desktop framework. Reference
        ///     assemblies get their ReferenceAssemblyAttribute removed and are cached next to the original.
        /// </summary>
        private static Assembly LoadWithoutLoadContext(string path)
        {
            lock (LoadLock)
            {
                var loadPath = path;
                try
                {
                    using (var module = ModuleDefMD.Load(path))
                    {
                        if (HasReferenceAssemblyAttribute(module))
                        {
                            var cache = Path.Combine(GetPatchedCacheDirectory(),
                                $"{Path.GetFileNameWithoutExtension(path)}-{module.MDToken.ToUInt32():X8}.dll");
                            if (!File.Exists(cache))
                            {
                                RemoveReferenceAssemblyAttribute(module);
                                module.Write(cache);
                            }
                            loadPath = cache;
                        }
                    }
                }
                catch
                {
                    loadPath = path; // fall back to loading the original bytes unpatched
                }
                return Assembly.Load(File.ReadAllBytes(loadPath));
            }
        }

        private static bool HasReferenceAssemblyAttribute(ModuleDef module) =>
            module.CustomAttributes.Any(a => a.TypeFullName == "System.Runtime.CompilerServices.ReferenceAssemblyAttribute") ||
            (module.Assembly?.CustomAttributes.Any(a => a.TypeFullName == "System.Runtime.CompilerServices.ReferenceAssemblyAttribute") ?? false);

        private static void RemoveReferenceAssemblyAttribute(ModuleDef module)
        {
            foreach (var attr in module.CustomAttributes
                .Where(a => a.TypeFullName == "System.Runtime.CompilerServices.ReferenceAssemblyAttribute").ToList())
                module.CustomAttributes.Remove(attr);
            if (module.Assembly != null)
                foreach (var attr in module.Assembly.CustomAttributes
                    .Where(a => a.TypeFullName == "System.Runtime.CompilerServices.ReferenceAssemblyAttribute").ToList())
                    module.Assembly.CustomAttributes.Remove(attr);
        }

        private static string GetPatchedCacheDirectory()
        {
            if (_patchedCacheDirectory != null)
                return _patchedCacheDirectory;
            var directory = Path.Combine(Path.GetTempPath(), "NETReactorSlayer-winref");
            Directory.CreateDirectory(directory);
            _patchedCacheDirectory = directory;
            return directory;
        }
    }
}
