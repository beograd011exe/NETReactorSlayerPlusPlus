#nullable enable annotations
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using de4dot.blocks;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace NETReactorSlayer.Core.Helper
{
    /// <summary>
    /// Ported from the "Fixed12" fork. Folds constant string expressions into one ldstr:
    /// string.Concat of literals / literal arrays, "x".Trim(), and Encoding.{ASCII,Unicode,UTF7,UTF8,UTF32}
    /// .GetString(constant byte[]) (inline stores or RuntimeHelpers.InitializeArray).
    /// Static only: nothing from the target is executed.
    /// </summary>
    internal class StringConcatFolder
    {
        public StringConcatFolder(ModuleDef module) => _module = module;

        private readonly ModuleDef _module;

        public int Run()
        {
            var replaced = 0;
            foreach (var method in _module.GetTypes().SelectMany(x => x.Methods).Where(x => x.HasBody))
                try
                {
                    currentMethod = method;
                    var instrs = method.Body.Instructions;
                    for (var i = 0; i < instrs.Count; i++)
                    {
                        var eval = EvaluateStringInstruction(instrs, i, true);
                        if (eval == null || !IsStraightLine(method, eval, i))
                            continue;

                        replaced++;
                        instrs[eval.StartIndex].OpCode = OpCodes.Ldstr;
                        instrs[eval.StartIndex].Operand = eval.Value;
                        if (eval.NopStartIndex != -1 && eval.NopEndIndex > eval.NopStartIndex)
                            for (var j = eval.NopStartIndex; j <= eval.NopEndIndex; j++)
                                MakeNop(instrs[j]);
                        for (var j = eval.StartIndex + 1; j <= i; j++)
                            MakeNop(instrs[j]);
                    }
                }
                catch { }

            return replaced;
        }

        private static void MakeNop(Instruction instr)
        {
            instr.OpCode = OpCodes.Nop;
            instr.Operand = null;
        }

        // Folding is only safe if nothing jumps into the middle of the folded range and no
        // exception-handler boundary sits inside it. (Not checked by the original Fixed12 code.)
        private static bool IsStraightLine(MethodDef method, StringEvalResult eval, int end)
        {
            var start = eval.NopStartIndex != -1 ? Math.Min(eval.StartIndex, eval.NopStartIndex) : eval.StartIndex;
            var instrs = method.Body.Instructions;
            var inner = new HashSet<Instruction>();
            for (var j = start + 1; j <= end; j++)
                inner.Add(instrs[j]);

            foreach (var instr in instrs)
                switch (instr.Operand)
                {
                    case Instruction target when inner.Contains(target):
                    case Instruction[] targets when targets.Any(inner.Contains):
                        return false;
                }

            return !method.Body.ExceptionHandlers.Any(eh =>
                inner.Contains(eh.TryStart) || inner.Contains(eh.TryEnd) || inner.Contains(eh.HandlerStart) ||
                inner.Contains(eh.HandlerEnd) || inner.Contains(eh.FilterStart));
        }

        private sealed class StringEvalResult
        {
            public string Value;
            public int StartIndex;

            public int NopStartIndex;
            public int NopEndIndex;

            public StringEvalResult(string value, int startIndex, int nopstartindex, int nopendindex)
            {
                Value = value;
                StartIndex = startIndex;
                NopStartIndex = nopstartindex;
                NopEndIndex = nopendindex;
            }
        }

        bool IsStringConcat(IMethod method, int expectedParams)
        {
            if (method.Name != "Concat") return false;
            if (method.DeclaringType?.FullName != "System.String") return false;
            if (method.MethodSig == null) return false;

            if (expectedParams >= 0)
                return method.MethodSig.Params.Count == expectedParams &&
                       method.MethodSig.Params.All(p => p.FullName == "System.String");

            // if expectedParams == -1 → string[] overload
            return method.MethodSig.Params.Count == 1 &&
                   method.MethodSig.Params[0].FullName == "System.String[]";
        }

        bool IsStringConcat(IMethod method)
        {
            if (method.Name != "Concat")
                return false;

            var declType = method.DeclaringType;
            if (declType == null)
                return false;

            if (declType.FullName != "System.String")
                return false;

            var sig = method.MethodSig;
            if (sig == null)
                return false;

            // Must return string
            if (sig.RetType.FullName != "System.String")
                return false;

            // Concat(string, string)
            if (sig.Params.Count == 2 &&
                sig.Params.All(p => p.FullName == "System.String"))
                return true;

            // Concat(string, string, string)
            if (sig.Params.Count == 3 &&
                sig.Params.All(p => p.FullName == "System.String"))
                return true;

            return false;
        }

        private StringEvalResult? TryEvaluateConcatArray(
    IList<Instruction> instrs,
    int callIndex)
        {
            int newarrIndex = -1;
            int startIndex = -1;
            int arrayLength = -1;

            //
            // Find:
            // ldc.i4.X
            // newarr System.String
            //
            for (int i = callIndex - 1; i >= 1; i--)
            {
                if (instrs[i].OpCode != OpCodes.Newarr)
                    continue;

                string? typeName = null;

                switch (instrs[i].Operand)
                {
                    case ITypeDefOrRef t:
                        typeName = t.FullName;
                        break;

                    case TypeSig sig:
                        typeName = sig.FullName;
                        break;
                }

                if (typeName != "System.String")
                    continue;

                int ldcIndex = SkipNopsBack(instrs, i - 1);

                if (ldcIndex < 0 || !instrs[ldcIndex].IsLdcI4())
                    continue;

                int len = instrs[ldcIndex].GetLdcI4Value();

                newarrIndex = i;
                startIndex = ldcIndex; // include ldc.i4
                arrayLength = len;
                break;
            }

            if (newarrIndex == -1)
                return null;

            var values = new string?[arrayLength];

            //
            // Parse:
            //
            // dup
            // ldc.i4.N
            // <string expression>
            // stelem.ref
            //
            for (int i = newarrIndex + 1; i < callIndex; i++)
            {
                if (instrs[i].OpCode != OpCodes.Stelem_Ref)
                    continue;

                if (i < 3)
                    return null;

                int valueInstrIndex = SkipNopsBack(instrs, i - 1);
                int arrayIndexPos = SkipNopsBack(instrs, valueInstrIndex - 1);

                if (valueInstrIndex < 0 || arrayIndexPos < 0)
                    return null;

                //
                // Find array index

                if (!instrs[arrayIndexPos].IsLdcI4()||instrs[arrayIndexPos].OpCode==OpCodes.Ldc_I4_M1)
                    return null;

                int arraySlot = instrs[arrayIndexPos].GetLdcI4Value();

                //
                // Evaluate value expression
                //
                var value = EvaluateStringInstruction(
                    instrs,
                    valueInstrIndex, false);

                if (value == null)
                    return null;

                if (arraySlot < 0 || arraySlot >= values.Length)
                    return null;

                values[arraySlot] = value.Value;

                //
                // Extend start index if expression starts earlier
                //
                startIndex = Math.Min(
                    startIndex,
                    value.StartIndex);
            }

            //
            // Ensure all elements assigned
            //
            for (int i = 0; i < values.Length; i++)
            {
                if (values[i] == null)
                    return null;
            }

            return new StringEvalResult(
                string.Concat(values),
                startIndex, -1, -1);
        }
        /*
        string? TryEvaluateConcatArray(IList<Instruction> instrs, int callIndex)
        {
            // Stack before call:
            // ...
            // newarr string
            // dup ldc.i4.x ldstr ... stelem.ref
            // ...
            // call String.Concat(string[])

            int newarrIndex = -1;
            int arrayLength = -1;

            for (int i = callIndex - 1; i >= 0; i--)
            {
                if (instrs[i].OpCode == OpCodes.Newarr)
                {
                    if (instrs[i].Operand is ITypeDefOrRef t &&
                        t.FullName == "System.String")
                    {
                        newarrIndex = i;

                        if (TryGetInt32(instrs[i - 1], out int len))
                        {
                            arrayLength = len;
                            break;
                        }
                    }
                }
            }

            if (newarrIndex == -1 || arrayLength < 0)
                return null;

            string?[] values = new string?[arrayLength];

            for (int i = newarrIndex + 1; i < callIndex; i++)
            {
                if (instrs[i].OpCode != OpCodes.Stelem_Ref)
                    continue;

                // Expected:
                // dup
                // ldc.i4 index
                // ldstr value
                // stelem.ref

                if (i < 3)
                    continue;

                if (!TryGetInt32(instrs[i - 2], out int idx))
                    continue;

                string? value = EvaluateStringInstruction(instrs, i - 1, false);

                if (idx >= 0 && idx < values.Length)
                    values[idx] = value;
            }

            if (values.Any(v => v == null))
                return null;

            return string.Concat(values!);
        }

        // Token: 0x06000072 RID: 114 RVA: 0x00013690 File Offset: 0x00011890
		[MethodImpl(MethodImplOptions.NoInlining)]
		private static IntPtr gEHrfEJaJ()
		{
			if (oMu6jVbdhHEH79DDhU.VlWPJj7bc7 == IntPtr.Zero)
			{
				oMu6jVbdhHEH79DDhU.VlWPJj7bc7 = oMu6jVbdhHEH79DDhU.r5dJ1Wps7("kernel ".Trim() + "32.dll");
			}
			return oMu6jVbdhHEH79DDhU.VlWPJj7bc7;
		}
        */

        bool IsStringConcat(Instruction callInstr)
        {
            if (callInstr.OpCode != OpCodes.Call && callInstr.OpCode != OpCodes.Callvirt)
                return false;

            if (callInstr.Operand is not IMethod method)
                return false;

            if (method.FullName != "System.String System.String::Concat(System.String[])")
                return false;

            if (method.MethodSig.Params.Count != 1 ||
                method.MethodSig.Params[0].FullName != "System.String[]")
                return false;

            return true;
        }

        StringEvalResult? EvaluateStringInstruction(IList<Instruction> instrs, int index, bool FirstInstr)
        {
            var instr = instrs[index];

            // ldstr "value"
           // if (!FirstInstr&&instr.OpCode == OpCodes.Ldstr)
            //   return (string)instr.Operand;

            // ldstr
            if (!FirstInstr && instr.OpCode == OpCodes.Ldstr)
                return new StringEvalResult((string)instr.Operand, index, -1, -1);

            // call instance string System.String::Trim()
            if ((instr.OpCode == OpCodes.Call || instr.OpCode == OpCodes.Callvirt)
                    && instr.Operand is IMethod m1 &&
                m1.DeclaringType.FullName == "System.String" &&
                m1.Name == "Trim")
            {
                int nopCount = 0;
                while ((index - 1 - nopCount)>0&&instrs[index - 1 - nopCount].OpCode == OpCodes.Nop)
                    nopCount++;

                var inner = EvaluateStringInstruction(instrs, index - 1 - nopCount, false);
                if (inner != null)
                    return new StringEvalResult(inner.Value.Trim(), inner.StartIndex, -1, -1);
                
            }

            if (IsEncodingGetString(instrs, index))
            {
                StringEvalResult? result = TryEvaluateEncodingGetString(instrs, index);
                if (result != null)
                    return result;
            }

            // Concat overloads
            if ((instr.OpCode == OpCodes.Call || instr.OpCode == OpCodes.Callvirt)
                && instr.Operand is IMethod cm &&
                cm.DeclaringType?.FullName == "System.String" &&
                cm.Name == "Concat")
            {
                // 2-arg
                if (IsStringConcat(cm, 2))
                {
                    int nopCount = 0;
                    while ((index - 1 - nopCount) > 0 && 
                        instrs[index - 1- nopCount].OpCode == OpCodes.Nop)
                        nopCount++;

                    var b = EvaluateStringInstruction(instrs, index - 1- nopCount, false);

                    while ((index - 2 - nopCount) > 0 && 
                        instrs[index - 2 - nopCount].OpCode == OpCodes.Nop)
                        nopCount++;

                    var a = EvaluateStringInstruction(instrs, index - 2 - nopCount, false);

                    if (a != null && b != null)
                    {
                        int start = Math.Min(a.StartIndex, b.StartIndex);
                        return new StringEvalResult(a.Value + b.Value, start, -1, -1);
                    }
                }

                // 3-arg
                if (IsStringConcat(cm, 3))
                {
                    int nopCount = 0;
                    while ((index - 1 - nopCount) > 0 && 
                        instrs[index - 1 - nopCount].OpCode == OpCodes.Nop)
                        nopCount++;

                    var c = EvaluateStringInstruction(instrs, index - 1 - nopCount, false);

                    while ((index - 2 - nopCount) > 0 && instrs[index - 2 - nopCount].OpCode == OpCodes.Nop)
                        nopCount++;

                    var b = EvaluateStringInstruction(instrs, index - 2 - nopCount, false);

                    while ((index - 3 - nopCount) > 0 && 
                        instrs[index - 3 - nopCount].OpCode == OpCodes.Nop)
                        nopCount++;

                    var a = EvaluateStringInstruction(instrs, index - 3 - nopCount, false);

                    if (a != null && b != null && c != null)
                    {
                        int start = Math.Min(a.StartIndex, Math.Min(b.StartIndex, c.StartIndex));
                        return new StringEvalResult(a.Value + b.Value + c.Value, start, -1, -1);
                    }
                }

                // 4-arg
                if (IsStringConcat(cm, 4))
                {
                    int nopCount = 0;
                    while ((index - 1 - nopCount) > 0 && 
                        instrs[index - 1 - nopCount].OpCode == OpCodes.Nop)
                        nopCount++;

                    var d = EvaluateStringInstruction(instrs, index - 1 - nopCount, false);

                    while ((index - 2 - nopCount) > 0 &&
                        instrs[index - 2 - nopCount].OpCode == OpCodes.Nop)
                        nopCount++;

                    var c = EvaluateStringInstruction(instrs, index - 2 - nopCount, false);

                    while ((index - 3 - nopCount) > 0 &&
                        instrs[index - 3 - nopCount].OpCode == OpCodes.Nop)
                        nopCount++;

                    var b = EvaluateStringInstruction(instrs, index - 3 - nopCount, false);

                    while ((index - 4 - nopCount) > 0 &&
                        instrs[index - 4 - nopCount].OpCode == OpCodes.Nop)
                        nopCount++;

                    var a = EvaluateStringInstruction(instrs, index - 4- nopCount, false);

                    if (a != null && b != null && c != null && d != null)
                    {
                        int start = Math.Min(Math.Min(a.StartIndex, b.StartIndex), Math.Min(c.StartIndex, d.StartIndex));
                        return new StringEvalResult(a.Value + b.Value + c.Value + d.Value, start, -1, -1);
                    }
                }

                // string[] overload
                if (IsStringConcat(instr))
                {
                    var result = TryEvaluateConcatArray(instrs, index);
                    if (result != null)
                    {
                        // Use the start index returned from TryEvaluateConcatArray
                        return result;
                   }
                }
            }

            /*
            // call string System.String::Concat(string, string)
            if (instr.OpCode == OpCodes.Call && instr.Operand is IMethod m2)
            {
                // 2-arg
                if (IsStringConcat(m2, 2))
                {
                    var a = EvaluateStringInstruction(instrs, index - 2, false);
                    var b = EvaluateStringInstruction(instrs, index - 1, false);
                    if (a != null && b != null)
                        return a + b;
                }

                // 3-arg
                if (IsStringConcat(m2, 3))
                {
                    var a = EvaluateStringInstruction(instrs, index - 3, false);
                    var b = EvaluateStringInstruction(instrs, index - 2, false);
                    var c = EvaluateStringInstruction(instrs, index - 1, false);
                    if (a != null && b != null && c != null)
                        return a + b + c;
                }

                // 4-arg
                if (IsStringConcat(m2, 4))
                {
                    var a = EvaluateStringInstruction(instrs, index - 4, false);
                    var b = EvaluateStringInstruction(instrs, index - 3, false);
                    var c = EvaluateStringInstruction(instrs, index - 2, false);
                    var d = EvaluateStringInstruction(instrs, index - 1, false);
                    if (a != null && b != null && c != null && d != null)
                        return a + b + c + d;
                }

                // Concat(string[])
                if (m2.Name == "Concat" &&
                    m2.MethodSig.Params.Count == 1 &&
                    m2.MethodSig.Params[0].FullName == "System.String[]")
                {
                    return TryEvaluateConcatArray(instrs, index);
                }

                // string[] overload
                if (IsStringConcat(m2, -1)) // -1 → string[]
                {
                    if (instrs[index - 1].OpCode == OpCodes.Newarr &&
                        instrs[index - 1].Operand is TypeSig elemType &&
                        elemType.FullName == "System.String")
                    {
                        // Collect all array elements if possible
                        // (more complex; usually for constant folding)
                    }
                }
            }
            */
            return null; // not a constant string
        }

        private sealed class ByteArrayEvalResult
        {
            public byte[] Bytes { get; }
            public int StartIndex { get; set; }

            public int NopStartIndex { get; }
            public int NopEndIndex { get; }
            public ByteArrayEvalResult(byte[] bytes, int startIndex, int nopstartIndex, int nopendIndex)
            {
                Bytes = bytes;
                StartIndex = startIndex;
                NopStartIndex = nopstartIndex;
                NopEndIndex = nopendIndex;
            }
        }

        private static int SkipNopsBack(IList<Instruction> instrs, int index)
        {
            while (index >= 0 && instrs[index].OpCode == OpCodes.Nop)
                index--;

            return index;
        }

        bool IsNewByteArray(Instruction instr)
        {
            if (instr.OpCode != OpCodes.Newarr)
                return false;

            string? typeName = null;

            switch (instr.Operand)
            {
                case ITypeDefOrRef t:
                    typeName = t.FullName;
                    break;

                case TypeSig sig:
                    typeName = sig.FullName;
                    break;
            }

            if (typeName != "System.Byte")
                return false;

            return true;
        }

        private ByteArrayEvalResult? TryEvaluateByteArray(
    IList<Instruction> instrs,
    int arrayReferenceIndex)
        {
            int newarrIndex = -1;
            int startIndex = -1;
            int arrayLength = -1;
            int i;
            for (i = arrayReferenceIndex; i >= 1; i--)
            {
                if (instrs[i].OpCode != OpCodes.Newarr)
                    continue;

                string? typeName = null;

                switch (instrs[i].Operand)
                {
                    case ITypeDefOrRef t:
                        typeName = t.FullName;
                        break;

                    case TypeSig sig:
                        typeName = sig.FullName;
                        break;
                }

                if (typeName != "System.Byte")
                    continue;

                int ldcIndex = SkipNopsBack(instrs, i - 1);

                if (ldcIndex < 0 || !instrs[ldcIndex].IsLdcI4() || 
                    instrs[ldcIndex].OpCode==OpCodes.Ldc_I4_M1)
                    continue;

                newarrIndex = i;
                startIndex = i - 1;
                arrayLength = instrs[ldcIndex].GetLdcI4Value();
                break;
            }

            if (newarrIndex == -1)
                return null;



            var values = new byte[arrayLength];
            var assigned = new bool[arrayLength];
            int RealEndIndex = -1;
            for (i = newarrIndex + 1; i < arrayReferenceIndex; i++)
            {
                if (instrs[i].OpCode != OpCodes.Stelem_I1)
                    continue;

                

                RealEndIndex = i;

                if (i < 3)
                    return null;

                // Skip backwards over nops to find the value and slot
                int valueIndex = SkipNopsBack(instrs, i - 1);
                int slotIndex = SkipNopsBack(instrs, valueIndex - 1);

                if (slotIndex < 0 || valueIndex < 0)
                    return null;

                // One byte that is not a constant makes the whole string unknown.
                if (!instrs[valueIndex].IsLdcI4() || !instrs[slotIndex].IsLdcI4())
                    return null;

                int slot = instrs[slotIndex].GetLdcI4Value();

                if (slot < 0 || slot >= values.Length)
                    return null;

                values[slot] = unchecked((byte)instrs[valueIndex].GetLdcI4Value());
                assigned[slot] = true;
            }

            int endIndex = i;

            for (i = 0; i < assigned.Length; i++)
            {
                if (!assigned[i])
                {
                    values[i] = 0;

                }
            }

            return new ByteArrayEvalResult(
                values,
                startIndex, startIndex, RealEndIndex);
        }

        private byte[]? TryGetFieldBytes(FieldDef field)
        {
            if (field.HasFieldRVA)
                return field.InitialValue;

            if (field.HasConstant && field.Constant.Value is byte[] bytes)
                return bytes;

            return null;
        }

        private bool IsInitializeArrayCall(Instruction instr)
        {
            if (instr.OpCode != OpCodes.Call)
                return false;

            if (instr.Operand is not IMethod method)
                return false;

            return method.DeclaringType?.FullName ==
                   "System.Runtime.CompilerServices.RuntimeHelpers"
                && method.Name == "InitializeArray";
        }

        MethodDef currentMethod;
        private StringEvalResult? TryEvaluateEncodingGetString(IList<Instruction> instrs, int callIndex)
        {

            if (!(instrs[callIndex].Operand is IMethod m))
                return null;

            if (m.DeclaringType?.FullName != "System.Text.Encoding")
                return null;

            if (m.Name != "GetString")
                return null;

            if (m.MethodSig.Params.Count != 1 ||
                m.MethodSig.Params[0].FullName != "System.Byte[]")
                return null;

            //
            // Stack:
            // Encoding.Unicode
            // byte[]
            // callvirt GetString

            int bytesIndex = SkipNopsBack(instrs, callIndex - 1);

            int ByteVarIndex = -1;
            ByteArrayEvalResult? byteResult = null;
            if (instrs[bytesIndex].IsLdloc() && currentMethod != null)
            {
                ByteVarIndex = instrs[bytesIndex].GetLocal(currentMethod.Body.Variables).Index;

                if (ByteVarIndex >= 0)
                {

                    int Stlocindex = 0;
                    for (int i = bytesIndex; i >= 0; i--)
                    {
                        if (instrs[i].IsStloc() && instrs[i].GetLocal(currentMethod.Body.Variables).Index == ByteVarIndex)
                        {
                            Stlocindex = i;
                            int possibleinitArrayindx = SkipNopsBack(instrs, i - 1);

                            if (possibleinitArrayindx > 0 && IsNewByteArray(instrs[possibleinitArrayindx]))
                            {

                                byteResult = TryEvaluateByteArray(instrs, bytesIndex);
                                if (byteResult == null)
                                    return null;

                                byteResult.StartIndex = bytesIndex;

                            }
                            else if (possibleinitArrayindx > 0 && IsInitializeArrayCall(instrs[possibleinitArrayindx]))
                            {
                                
                                int PosibleFieldIndx = SkipNopsBack(instrs, possibleinitArrayindx - 1);
                                if (PosibleFieldIndx>0&& instrs[PosibleFieldIndx]!=null&&instrs[PosibleFieldIndx].OpCode==OpCodes.Ldtoken)
                                {
                                if (instrs[PosibleFieldIndx].Operand!=null&& instrs[PosibleFieldIndx].Operand is FieldDef)
                                {
                                        FieldDef byteField = instrs[PosibleFieldIndx].Operand as FieldDef;
                                        if (byteField!=null)
                                        {
                                            byte[]? fvalue = TryGetFieldBytes(byteField);
                                            if (fvalue!=null&& fvalue.Length>0)
                                            {
                                            int NopStart = -1;
                                            int PossibleBefore1 = SkipNopsBack(instrs, PosibleFieldIndx - 1);
                                                if (PossibleBefore1>0&& instrs[PossibleBefore1].OpCode == OpCodes.Dup)
                                                {
                                                    int PossibleBefore2 = SkipNopsBack(instrs, PossibleBefore1 - 1);
                                                    if (PossibleBefore2 > 0 && instrs[PossibleBefore2].OpCode == OpCodes.Newarr)
                                                    {
                                                        int PossibleBefore3 = SkipNopsBack(instrs, PossibleBefore2 - 1);
                                                        if (PossibleBefore3 > 0 && instrs[PossibleBefore3].IsLdcI4())
                                                        {
                                                            NopStart = PossibleBefore3;
                                                        }
                                                        
                                                        }
                                                    }

                                                byteResult = new ByteArrayEvalResult(
                                                       fvalue,
                                                       bytesIndex, NopStart, Stlocindex);
                                            }
                                        }
                                }

                                }

                            }
                            else  // if not IsInitializeArrayCall
                            {
                                if (instrs[possibleinitArrayindx].IsLdloc())
                                {
                                    
                                    byteResult = TryEvaluateByteArray(instrs, possibleinitArrayindx);
                                    if (byteResult == null)
                                        return null;

                                    byteResult.StartIndex = bytesIndex;
                                }
                            }

                            break; // only the last store before the use counts; the local may be reused
                        }
                    }
                }

            }
            else
            {

                byteResult = TryEvaluateByteArray(instrs, bytesIndex);
            if (byteResult == null)
                return null;

            }


            if (byteResult == null)
                return null;

            int encodingIndex = SkipNopsBack(instrs, byteResult.StartIndex - 1);

            bool Unicode = false;
            bool Ascii = false;
            bool UTF7 = false;
            bool UTF8 = false;
            bool UTF32 = false;



            if (IsEncodingAscii(instrs, encodingIndex))
                Ascii = true;
            else if (IsEncodingUnicode(instrs, encodingIndex))
                Unicode = true;
            else if (IsEncodingUTF7(instrs, encodingIndex))
                UTF7 = true;
            else if (IsEncodingUTF8(instrs, encodingIndex))
                UTF8 = true;
            else if (IsEncodingUTF32(instrs, encodingIndex))
                UTF32 = true;

            if (!Ascii && !Unicode && !UTF7 && !UTF8 && !UTF32)
                return null;

            string value = "";
            if (Ascii)
                value  = Encoding.ASCII.GetString(byteResult.Bytes);
            else if (Unicode)
                value = Encoding.Unicode.GetString(byteResult.Bytes);
            if (UTF7)
#pragma warning disable SYSLIB0001 // decoding the target's own UTF-7 literal, not choosing an encoding
                value = Encoding.UTF7.GetString(byteResult.Bytes);
#pragma warning restore SYSLIB0001
            else if (UTF8)
                value = Encoding.UTF8.GetString(byteResult.Bytes);
            else if (UTF32)
                value = Encoding.UTF32.GetString(byteResult.Bytes);

            return new StringEvalResult(
                value,
                encodingIndex, byteResult.NopStartIndex, byteResult.NopEndIndex);
        }

        private bool IsEncodingGetString(IList<Instruction> instrs, int index)
        {
            if (index < 0)
                return false;

            var instr = instrs[index];

            if ((instr.OpCode != OpCodes.Call) &&
                (instr.OpCode != OpCodes.Callvirt))
                return false;

            if (!(instr.Operand is IMethod m))
                return false;

            if (m.DeclaringType?.FullName != "System.Text.Encoding")
                return false;

            if (m.Name != "GetString")
                return false;

            if (m.MethodSig.Params.Count != 1 ||
                m.MethodSig.Params[0].FullName != "System.Byte[]")
                return false;

            return true;
        }

        private bool IsEncodingUnicode(IList<Instruction> instrs, int index)
        {
            if (index < 0)
                return false;

            var instr = instrs[index];

            if ((instr.OpCode != OpCodes.Call) &&
                (instr.OpCode != OpCodes.Callvirt))
                return false;

            if (!(instr.Operand is IMethod m))
                return false;

            return m.DeclaringType?.FullName == "System.Text.Encoding" &&
                m.Name == "get_Unicode";
        }

        private bool IsEncodingAscii(IList<Instruction> instrs, int index)
        {
            if (index < 0)
                return false;

            var instr = instrs[index];

            if ((instr.OpCode != OpCodes.Call) &&
                (instr.OpCode != OpCodes.Callvirt))
                return false;

            if (!(instr.Operand is IMethod m))
                return false;

            return m.DeclaringType?.FullName == "System.Text.Encoding" &&
                m.Name == "get_ASCII";
        }

        private bool IsEncodingUTF7(IList<Instruction> instrs, int index)
        {
            if (index < 0)
                return false;

            var instr = instrs[index];

            if ((instr.OpCode != OpCodes.Call) &&
                (instr.OpCode != OpCodes.Callvirt))
                return false;

            if (!(instr.Operand is IMethod m))
                return false;

            return m.DeclaringType?.FullName == "System.Text.Encoding" &&
                m.Name == "get_UTF7";
        }
        private bool IsEncodingUTF8(IList<Instruction> instrs, int index)
        {
            if (index < 0)
                return false;

            var instr = instrs[index];

            if ((instr.OpCode != OpCodes.Call) &&
                (instr.OpCode != OpCodes.Callvirt))
                return false;

            if (!(instr.Operand is IMethod m))
                return false;

            return m.DeclaringType?.FullName == "System.Text.Encoding" &&
                m.Name == "get_UTF8";
        }

        private bool IsEncodingUTF32(IList<Instruction> instrs, int index)
        {
            if (index < 0)
                return false;

            var instr = instrs[index];

            if ((instr.OpCode != OpCodes.Call) &&
                (instr.OpCode != OpCodes.Callvirt))
                return false;

            if (!(instr.Operand is IMethod m))
                return false;

            return m.DeclaringType?.FullName == "System.Text.Encoding" &&
                m.Name == "get_UTF32";
        }

    }
}
