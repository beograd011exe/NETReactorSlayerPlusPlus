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

namespace NETReactorSlayer.Core.Helper
{
    /// <summary>
    /// Unpacks the payload NET Reactor stores in its encrypted assembly resource.
    /// <para>
    /// The codec depends on the build — QuickLZ, raw deflate (no zlib header, the 6.x default) or Brotli — and
    /// the payload is always a .NET module because the caller feeds it to <c>ModuleDefMD.Load</c>.
    /// </para>
    /// <para>
    /// "The decompressor did not throw" is <b>not</b> proof that it understood the input: BrotliSharpLib returns
    /// an empty buffer for data that is not Brotli, and SharpZipLib can stop early without error. Trying the
    /// codecs in a chain and accepting the first non-throwing result therefore silently returned an empty
    /// payload for deflate-compressed resources (observed on a protected sample, which then failed with
    /// a confusing `DataReaderException: There's not enough bytes left to read` from the PE reader). A candidate
    /// only wins when its output actually looks like a module.
    /// </para>
    /// </summary>
    internal static class PayloadDecompressor
    {
        /// <summary>Unpacks <paramref name="payload"/>, or returns null when no codec yields a module.</summary>
        public static byte[] Decompress(byte[] payload)
        {
            if (payload == null || payload.Length == 0)
                return null;

            foreach (var decompress in Codecs)
                try
                {
                    var result = decompress(payload);
                    if (IsModule(result))
                        return result;
                }
                catch { }

            return null;
        }

        /// <summary>True when <paramref name="data"/> starts with the DOS header a .NET module always has.</summary>
        public static bool IsModule(byte[] data) =>
            data is { Length: > ModuleHeaderLength } && data[0] == (byte)'M' && data[1] == (byte)'Z';

        private const int ModuleHeaderLength = 0x40;

        private static readonly Func<byte[], byte[]>[] Codecs =
        {
            // QuickLZ is self-validating (signature stored at both ends), raw deflate is what NE 6.x uses, and
            // Brotli goes last: it is the slowest and the least strict about input that is not its own.
            QuickLz.Decompress,
            bytes => DeobUtils.Inflate(bytes, true),
            DeobUtils.BrotliDecompress
        };
    }
}