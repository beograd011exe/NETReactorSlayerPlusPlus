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
using System.Text;

namespace NETReactorSlayer.Core.Virtualization
{
    /// <summary>
    ///     How the operand of a VM opcode is encoded in the byte stream. The authoritative mapping for a
    ///     given sample is the opcode table stored in the VM module itself; these values only describe it.
    /// </summary>
    internal enum VmOperandKind : byte
    {
        None = 0,
        Int32 = 1,
        Int64 = 2,
        Single = 3,
        Double = 4,
        Switch = 5
    }

    internal sealed class VmInstruction
    {
        public int Index;
        public byte Op;

        /// <summary>Set for remapped builds when the opcode is a plain CIL operator; <see cref="Op" /> is unused then.</summary>
        public dnlib.DotNet.Emit.OpCode Direct;

        /// <summary>null, int, long, float, double or int[] (switch targets).</summary>
        public object Operand;

        public override string ToString() => Operand == null ? $"op{Op}" : $"op{Op} {Operand}";
    }

    internal sealed class VmExceptionHandler
    {
        public int TryStart;
        public int TryEnd;
        public int HandlerStart;
        public int HandlerEnd;

        /// <summary>0 = catch, 1 = filter, 2 = finally, anything else = fault.</summary>
        public int Kind;

        /// <summary>Catch type token (Kind 0) or filter offset (Kind 1).</summary>
        public int Extra;
    }

    internal sealed class VmMethod
    {
        /// <summary>Metadata token of the original (now virtualized) method.</summary>
        public int Token;

        /// <summary>Encoded local types: (type &amp; 0x1F) | 0x20 when the local is a managed pointer.</summary>
        public int[] Locals = Array.Empty<int>();

        public List<VmExceptionHandler> Handlers = new();
        public List<VmInstruction> Instructions = new();
    }

    /// <summary>
    ///     Parser for NET Reactor's code-virtualization module (the "AnnotationPool.SeparatedAnnotation"
    ///     style resource). Layout, all integers are NE's variable length encoding:
    ///     <code>
    ///       [byte flag]             only in builds that shuffle the opcode numbers (0 or 1)
    ///       int                     opcode table entry count
    ///       [byte opcode, byte operandKind] * count
    ///       int                     string count, then [int byteLength, UTF-16LE chars] * count
    ///       int                     method count, then [int byteLength] * count
    ///       method blob * count:
    ///         int token, int localCount, int handlerCount, int instructionCount
    ///         int[localCount]       encoded local types
    ///         [int tryStart, int tryEnd, int handlerStart, int handlerEnd, int kind, int extra] * handlerCount
    ///         instruction * instructionCount: [byte opcode, operand per opcode table]
    ///     </code>
    /// </summary>
    internal sealed class VmModule
    {
        public byte[] OpTable = new byte[256];
        public List<string> Strings = new();
        public List<VmMethod> Methods = new();

        /// <summary>Opcode table entries actually present (used to sanity check a candidate resource).</summary>
        public int OpCount { get; private set; }

        /// <summary>True when the opcode numbers are specific to this build and need <see cref="Remap" />.</summary>
        public bool ShuffledOpcodes { get; private set; }

        /// <summary>
        ///     Rewrites build specific opcode numbers to the canonical ones. Opcodes missing from the map become
        ///     <see cref="UnknownOp" />, which the translator rejects.
        /// </summary>
        public void Remap(IReadOnlyDictionary<byte, VmSemantic> map)
        {
            foreach (var instruction in Methods.SelectMany(x => x.Instructions))
                if (map.TryGetValue(instruction.Op, out var semantic))
                {
                    instruction.Op = semantic.Direct == null ? semantic.Canonical : UnknownOp;
                    instruction.Direct = semantic.Direct;
                }
                else
                {
                    instruction.Op = UnknownOp;
                }

            ShuffledOpcodes = false;
        }

        public const byte UnknownOp = 255;

        public static bool TryParse(byte[] data, out VmModule module, out string error)
        {
            if (TryParseLayout(data, out module, out error))
            {
                // Some builds shuffle the numbers without the flag byte; the operand kinds give them away.
                var table = module.OpTable;
                module.ShuffledOpcodes = module.Methods.SelectMany(x => x.Instructions).Any(x =>
                    VmOps.OperandKind(x.Op) is { } kind && (VmOperandKind)table[x.Op] != kind);
                return true;
            }

            // The parser rejects trailing or missing bytes, so a wrong guess about the flag cannot pass.
            if (data == null || data.Length < 9 || data[0] > 1 ||
                !TryParseLayout(data.Skip(1).ToArray(), out module, out _))
                return false;
            module.ShuffledOpcodes = true;
            error = null;
            return true;
        }

        private static bool TryParseLayout(byte[] data, out VmModule module, out string error)
        {
            module = null;
            error = null;
            if (data == null || data.Length < 8)
            {
                error = "resource is too small";
                return false;
            }

            try
            {
                var reader = new NeReader(data);
                var result = new VmModule();

                var opCount = reader.ReadInt();
                if (opCount <= 0 || opCount > 256)
                {
                    error = $"implausible opcode table size ({opCount})";
                    return false;
                }

                for (var i = 0; i < opCount; i++)
                {
                    var op = reader.ReadByte();
                    var kind = reader.ReadByte();
                    if (kind > (byte)VmOperandKind.Switch)
                    {
                        error = $"opcode 0x{op:X2} has an unknown operand kind ({kind})";
                        return false;
                    }

                    result.OpTable[op] = kind;
                }

                result.OpCount = opCount;

                var stringCount = reader.ReadInt();
                if (stringCount < 0 || stringCount > 1 << 20)
                {
                    error = $"implausible string count ({stringCount})";
                    return false;
                }

                for (var i = 0; i < stringCount; i++)
                {
                    var length = reader.ReadInt();
                    if (length < 0 || length % 2 != 0 || length > reader.Remaining)
                    {
                        error = $"string #{i} has an invalid length ({length})";
                        return false;
                    }

                    result.Strings.Add(Encoding.Unicode.GetString(reader.ReadBytes(length)));
                }

                var methodCount = reader.ReadInt();
                if (methodCount <= 0 || methodCount > 1 << 20)
                {
                    error = $"implausible method count ({methodCount})";
                    return false;
                }

                var sizes = new int[methodCount];
                long total = 0; // many blobs, each bounded by Remaining, can still overflow an int sum
                for (var i = 0; i < methodCount; i++)
                {
                    sizes[i] = reader.ReadInt();
                    if (sizes[i] < 0 || sizes[i] > reader.Remaining)
                    {
                        error = $"method #{i} has an invalid size ({sizes[i]})";
                        return false;
                    }

                    total += sizes[i];
                }

                if (total > reader.Remaining)
                {
                    error = "method blobs overrun the resource";
                    return false;
                }

                var baseOffset = reader.Position;
                var offsets = new int[methodCount];
                var running = baseOffset;
                for (var i = 0; i < methodCount; i++)
                {
                    offsets[i] = running;
                    running += sizes[i];
                }

                for (var i = 0; i < methodCount; i++)
                {
                    reader.Position = offsets[i];
                    result.Methods.Add(ReadMethod(reader, result.OpTable, i));
                    if (reader.Position != offsets[i] + sizes[i])
                    {
                        error = $"method #{i} takes {reader.Position - offsets[i]} byte(s), {sizes[i]} were declared";
                        return false;
                    }
                }

                reader.Position = baseOffset + (int)total;

                // Trailing bytes mean we did not understand the layout: refuse rather than emit garbage.
                if (reader.Remaining > 8)
                {
                    error = $"{reader.Remaining} unparsed byte(s) left after the last method";
                    return false;
                }

                module = result;
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static VmMethod ReadMethod(NeReader reader, byte[] opTable, int index)
        {
            var method = new VmMethod
            {
                Token = reader.ReadInt()
            };

            var localCount = reader.ReadInt();
            var handlerCount = reader.ReadInt();
            var instructionCount = reader.ReadInt();

            if (localCount < 0 || localCount > 1 << 20)
                throw new InvalidDataException($"method #{index}: invalid local count {localCount}");
            if (handlerCount < 0 || handlerCount > 1 << 16)
                throw new InvalidDataException($"method #{index}: invalid handler count {handlerCount}");
            if (instructionCount < 0 || instructionCount > 1 << 24)
                throw new InvalidDataException($"method #{index}: invalid instruction count {instructionCount}");

            method.Locals = new int[localCount];
            for (var i = 0; i < localCount; i++)
                method.Locals[i] = reader.ReadInt();

            for (var i = 0; i < handlerCount; i++)
                method.Handlers.Add(new VmExceptionHandler
                {
                    TryStart = reader.ReadInt(),
                    TryEnd = reader.ReadInt(),
                    HandlerStart = reader.ReadInt(),
                    HandlerEnd = reader.ReadInt(),
                    Kind = reader.ReadInt(),
                    Extra = reader.ReadInt()
                });

            for (var i = 0; i < instructionCount; i++)
            {
                var instruction = new VmInstruction { Index = i, Op = reader.ReadByte() };
                switch ((VmOperandKind)opTable[instruction.Op])
                {
                    case VmOperandKind.None:
                        break;
                    case VmOperandKind.Int32:
                        instruction.Operand = reader.ReadInt();
                        break;
                    case VmOperandKind.Int64:
                        instruction.Operand = BitConverter.ToInt64(reader.ReadBytes(8), 0);
                        break;
                    case VmOperandKind.Single:
                        instruction.Operand = BitConverter.ToSingle(reader.ReadBytes(4), 0);
                        break;
                    case VmOperandKind.Double:
                        instruction.Operand = BitConverter.ToDouble(reader.ReadBytes(8), 0);
                        break;
                    case VmOperandKind.Switch:
                        var count = reader.ReadInt();
                        if (count < 0 || count > 1 << 20)
                            throw new InvalidDataException($"method #{index}: invalid switch size {count}");
                        var targets = new int[count];
                        for (var j = 0; j < count; j++)
                            targets[j] = reader.ReadInt();
                        instruction.Operand = targets;
                        break;
                    default:
                        throw new InvalidDataException($"method #{index}: unknown operand kind for opcode {instruction.Op}");
                }

                method.Instructions.Add(instruction);
            }

            return method;
        }

        /// <summary>Reader for NE's variable length integer encoding plus little endian primitives.</summary>
        private sealed class NeReader
        {
            private readonly byte[] _data;

            public NeReader(byte[] data) => _data = data;

            public int Position { get; set; }

            public int Remaining => _data.Length - Position;

            public byte ReadByte()
            {
                if (Position >= _data.Length)
                    throw new EndOfStreamException();
                return _data[Position++];
            }

            public byte[] ReadBytes(int count)
            {
                if (count < 0 || Position + count > _data.Length)
                    throw new EndOfStreamException();
                var result = new byte[count];
                Buffer.BlockCopy(_data, Position, result, 0, count);
                Position += count;
                return result;
            }

            /// <summary>NE's 7-bits-per-byte, 6-bit-first encoding with a sign flag in bit 0x40.</summary>
            public int ReadInt()
            {
                var first = ReadByte();
                uint value = (uint)(first & 0x3F);
                var negative = (first & 0x40) != 0;
                if (first >= 128)
                {
                    var shift = 0;
                    while (true)
                    {
                        var current = ReadByte();
                        value |= (uint)(current & 0x7F) << (7 * shift + 6);
                        if (current < 128)
                            break;
                        shift++;
                        if (shift > 4)
                            throw new InvalidDataException("variable length integer is too long");
                    }
                }

                return negative ? (int)~value : (int)value;
            }
        }
    }
}
