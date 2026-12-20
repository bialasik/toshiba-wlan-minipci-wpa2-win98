// Find code that auto-analysis missed and make every function decompile.
// Runs after auto-analysis (and FixupFunctions for PE), before ExportDecomp. Passes, repeated
// until nothing changes:
//  1. entry points without code or function: disassemble and create the function
//  2. switch tables (JMP [reg*4+tbl], JMP CS:[reg+tbl]) that analysis did not recover, plus
//     16-bit tables it recovered with entries running past the end of the table
//     direct jumps to imports become call-return (tail calls), so the decompiler stops there
//     (16-bit) code addresses that only data or constants hold: far pointers in the data
//     segment and in code (the selector carries an NE relocation), near offsets loaded as
//     immediates and later called or jumped through, near offsets in data-segment tables
//     a function that only one other function falls (16-bit: or jumps) into is merged into it
//  3. instructions outside any function: create a function at the start of each run
//  4. undefined bytes in executable blocks: skip padding, accept a start only if the flow from
//     it decodes cleanly (flowCheck, on PseudoDisassembler) or it is a known Win16 prologue
// When the passes converge: code that nothing references, right after a return or jump, becomes
// a function too; then the passes run again.
// Then every function is decompiled; on failure a locked signature is reset to dynamic storage,
// and when the decompiler cannot recover a jump table whose targets are known, an override is
// written (also for tables in shared code that the function reaches by jumps). Prints
// everything it creates or changes, and what still does not decompile. Auto-analysis does not
// run on its changes (getScriptAnalysisMode), so the saved project is what was exported.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import java.util.*;

public class RepairCode extends GhidraScript {
    Memory mem;
    Listing listing;
    ReferenceManager rm;
    PseudoDisassembler pd;
    boolean seg16;
    int dgroup = -1;                                         // NE automatic data segment (DS)
    int changes;

    // Win16 far prologues: mov ax,ds / push ds; pop ax, then nop, optional inc bp, push bp; mov bp,sp
    static final int[][] PROLOGUES16 = {
        {0x8c, 0xd8, 0x90, 0x45, 0x55, 0x8b, 0xec},
        {0x8c, 0xd8, 0x90, 0x55, 0x8b, 0xec},
        {0x1e, 0x58, 0x90, 0x45, 0x55, 0x8b, 0xec},
        {0x1e, 0x58, 0x90, 0x55, 0x8b, 0xec},
    };

    @Override
    public void run() throws Exception {
        mem = currentProgram.getMemory();
        listing = currentProgram.getListing();
        rm = currentProgram.getReferenceManager();
        pd = new PseudoDisassembler(currentProgram);
        seg16 = currentProgram.getAddressFactory().getDefaultAddressSpace() instanceof SegmentedAddressSpace;
        if (seg16) {
            // one writable, initialized, non-executable "Data" block: the NE automatic data segment
            List<MemoryBlock> data = new ArrayList<>();
            for (MemoryBlock b : mem.getBlocks())
                if (b.getName().startsWith("Data") && b.isWrite() && b.isInitialized() && !b.isExecute()) data.add(b);
            if (data.size() == 1) dgroup = ((SegmentedAddress) data.get(0).getStart()).getSegment();
            println("DGROUP segment: " + (dgroup < 0 ? "unknown" : String.format("%04x", dgroup)));
        }
        for (int round = 1; round <= 10; round++) {
            repairPasses();
            if (unreferencedCode() == 0) break;
        }
        decompileAll();
    }

    // The script's changes are final: no auto-analysis of them afterwards (headless would run
    // it after the last post script and save its result, not the state that was exported).
    @Override
    public AnalysisMode getScriptAnalysisMode() { return AnalysisMode.DISABLED; }

    void repairPasses() throws Exception {
        for (int pass = 1; pass <= 50; pass++) {
            changes = 0;
            entryPoints();
            jumpTables();
            if (seg16) localPointerJumps();
            importJumps();
            if (seg16) codePointers();
            mergeCaseFunctions();
            mergeTails();
            fixupAllBodies();
            danglingFlows();
            orphanRuns();
            undefinedRanges();
            fixupAllBodies();
            println("pass " + pass + ": " + changes + " changes");
            if (changes == 0) break;
        }
    }

    boolean isExec(Address a) {
        MemoryBlock b = a == null ? null : mem.getBlock(a);
        return b != null && b.isExecute() && b.isInitialized();
    }

    int u8(Address a) throws MemoryAccessException { return mem.getByte(a) & 0xff; }

    Function makeFunction(Address a, String why) {
        try {
            if (getInstructionAt(a) == null) {
                if (getInstructionContaining(a) != null) return null;
                Data d = getDataAt(a);
                if (d != null && d.isDefined()) return null;
                if (!disassemble(a)) return null;
            }
            Function f = getFunctionAt(a);
            if (f != null) return f;
            f = createFunction(a, null);
            if (f != null) { changes++; println("  function " + a + " (" + why + ")" + bytesAt(a, 8)); }
            return f;
        } catch (Exception e) {
            println("  failed at " + a + ": " + e.getMessage());
            return null;
        }
    }

    String bytesAt(Address a, int n) {
        StringBuilder sb = new StringBuilder(" [");
        try { for (int i = 0; i < n; i++) sb.append(String.format("%02x", u8(a.add(i)))); }
        catch (Exception e) { }
        return sb.append("]").toString();
    }

    // ---- 1. entry points
    void entryPoints() {
        AddressIterator it = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        List<Address> eps = new ArrayList<>();
        while (it.hasNext()) eps.add(it.next());
        for (Address a : eps) {
            if (!isExec(a) || getFunctionAt(a) != null) continue;
            makeFunction(a, "entry point " + getSymbolAt(a));
        }
    }

    // ---- 2. switch tables
    void jumpTables() throws Exception { jumpTables(null); }

    void jumpTables(AddressSetView where) throws Exception {
        List<Instruction> jumps = new ArrayList<>();
        for (Instruction ins : where == null ? listing.getInstructions(true) : listing.getInstructions(where, true))
            if (ins.getFlowType().isJump() && ins.getFlowType().isComputed()) jumps.add(ins);
        for (Instruction ins : jumps) repairJump(ins);
    }

    void repairJump(Instruction ins) throws Exception {
        String txt = ins.toString();
        int size = txt.contains("dword ptr") ? 4 : txt.contains("word ptr") ? 2 : 0;
        if (size == 0 || !txt.contains("[")) return;
        if (seg16) dropBadTargets(ins);
        Register idx = null;
        Scalar disp = null;
        for (Object o : ins.getOpObjects(0)) {
            if (o instanceof Register && !((Register) o).getName().matches("[CDEFGS]S")) idx = (Register) o;
            else if (o instanceof Scalar) disp = (Scalar) o;
        }
        if (idx == null) return;                            // JMP [abs]: not a table
        Address tbl;
        if (seg16 && !txt.contains("CS:")) {
            // JMP word ptr [R(+d)] with R = MOV R,imm (+ ADD R,reg): table in DGROUP
            Long base = baseImmediate(ins, idx);
            if (base == null || dgroup < 0) return;
            long off = base + (disp == null ? 0 : disp.getUnsignedValue());
            tbl = ((SegmentedAddressSpace) ins.getAddress().getAddressSpace()).getAddress(dgroup, (int) (off & 0xffff));
            idx = null;
        } else if (disp == null) {
            return;                                         // JMP [BX] with unknown base
        } else if (seg16) {
            tbl = sameSegment(ins.getAddress(), disp.getUnsignedValue());
        } else {
            tbl = toAddr(disp.getUnsignedValue());
        }
        MemoryBlock tb = mem.getBlock(tbl);
        if (tb == null || !tb.isInitialized()) return;
        Set<Address> known = computedTargets(ins);
        int bound = idx == null ? 512 : tableBound(ins, idx);
        List<Address> found = scanTable(ins, tbl, size, bound);
        if (found.isEmpty()) return;
        Set<Address> mine = new TreeSet<>(found);
        if (mine.equals(known)) return;
        if (!seg16 && !mine.containsAll(known)) return;     // PE: keep what analysis recovered
        Set<Address> removed = new TreeSet<>(known);
        removed.removeAll(mine);
        if (!removed.isEmpty()) {                           // 16-bit: analysis read past the end of the table
            for (Reference r : rm.getReferencesFrom(ins.getAddress()))
                if (r.getReferenceType().isComputed() && r.getReferenceType().isJump() && removed.contains(r.getToAddress()))
                    rm.delete(r);
            println("  table " + tbl + " for " + ins.getAddress() + ": replaced " + known.size() + " targets by " + mine.size());
        }
        applyTable(ins, tbl, size, found, bound < 512);
        if (!removed.isEmpty()) for (Address t : removed) clearOrphanFlow(t);
    }

    // 16-bit: JMP word ptr [BP+d] where the function stores code addresses into [BP+d], directly
    // (MOV [BP+d],imm) or through a register loaded just before (MOV r,imm / MOV r,CS:[imm]).
    void localPointerJumps() throws Exception {
        List<Instruction> jumps = new ArrayList<>();
        for (Instruction ins : listing.getInstructions(true)) {
            if (!(ins.getFlowType().isJump() && ins.getFlowType().isComputed())) continue;
            if (!ins.toString().matches("JMP word ptr (SS:)?\\[BP \\+ -?0x[0-9a-f]+\\]")) continue;
            if (getFunctionContaining(ins.getAddress()) == null) continue;
            jumps.add(ins);
        }
        for (Instruction jmp : jumps) {
            Function f = getFunctionContaining(jmp.getAddress());
            String slot = jmp.toString().replaceAll(".*\\[(BP \\+ -?0x[0-9a-f]+)\\].*", "$1");
            Set<Address> targets = new TreeSet<>();
            for (Instruction st : listing.getInstructions(f.getBody(), true)) {
                String t = st.toString();
                if (!t.startsWith("MOV word ptr [" + slot + "],") && !t.startsWith("MOV word ptr SS:[" + slot + "],")) continue;
                Object[] src = st.getOpObjects(1);
                Long off = null;
                if (src.length == 1 && src[0] instanceof Scalar) off = ((Scalar) src[0]).getUnsignedValue();
                else if (src.length == 1 && src[0] instanceof Register) off = loadedValue(st, (Register) src[0]);
                if (off == null) continue;
                Address a = sameSegment(jmp.getAddress(), off);
                Instruction at = getInstructionContaining(a);
                if (at != null && !at.getAddress().equals(a)) continue;
                if (at == null) { try { if (pd.disassemble(a) == null) continue; } catch (Exception e) { continue; } }
                targets.add(a);
            }
            targets.removeAll(computedTargets(jmp));
            if (targets.isEmpty()) continue;
            for (Address a : targets) {
                if (getInstructionAt(a) == null) disassemble(a);
                rm.addMemoryReference(jmp.getAddress(), a, RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0);
            }
            ArrayList<Address> all = new ArrayList<>(computedTargets(jmp));
            new JumpTable(jmp.getAddress(), all, true, 0).writeOverride(f);
            CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor);
            changes++;
            println("  local pointer jump " + jmp.getAddress() + " in " + f.getName() + ": " + all);
        }
    }

    // Value of register r just before 'use': MOV r,imm or MOV r,CS:[imm] (word read from code).
    Long loadedValue(Instruction use, Register r) {
        Instruction ins = use;
        for (int i = 0; i < 4; i++) {
            ins = getInstructionBefore(ins.getAddress());
            if (ins == null) return null;
            if (ins.getMnemonicString().equals("MOV") && ins.getNumOperands() == 2) {
                Object[] d = ins.getOpObjects(0), s = ins.getOpObjects(1);
                if (d.length == 1 && r.equals(d[0])) {
                    if (s.length == 1 && s[0] instanceof Scalar && !ins.toString().contains("[")) return ((Scalar) s[0]).getUnsignedValue();
                    java.util.regex.Matcher mm = java.util.regex.Pattern.compile(",CS:\\[0x([0-9a-f]+)\\]$").matcher(ins.toString());
                    if (mm.find()) {
                        try {
                            Address w = sameSegment(ins.getAddress(), Long.parseLong(mm.group(1), 16));
                            return (long) (mem.getShort(w) & 0xffff);
                        } catch (Exception e) { return null; }
                    }
                    return null;
                }
            }
            for (Object o : ins.getResultObjects()) if (o instanceof Register && ((Register) o).getBaseRegister().equals(r.getBaseRegister())) return null;
        }
        return null;
    }

    // Targets that analysis recovered but that cannot be code: zeros, the middle of an instruction
    // of some function, or undecodable bytes.
    void dropBadTargets(Instruction ins) {
        List<Address> bad = new ArrayList<>();
        for (Address t : computedTargets(ins)) {
            boolean ok;
            try {
                Instruction at = getInstructionContaining(t);
                ok = !(u8(t) == 0 && u8(t.add(1)) == 0)
                        && !(at != null && !at.getAddress().equals(t) && getFunctionContaining(at.getAddress()) != null)
                        && (at != null || pd.disassemble(t) != null);
            } catch (Exception e) { ok = false; }
            if (!ok) bad.add(t);
        }
        if (bad.isEmpty()) return;
        for (Reference r : rm.getReferencesFrom(ins.getAddress()))
            if (r.getReferenceType().isComputed() && bad.contains(r.getToAddress())) rm.delete(r);
        Function f = getFunctionContaining(ins.getAddress());
        if (f != null) try { CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor); } catch (Exception e) { }
        for (Address t : bad) clearOrphanFlow(t);
        changes++;
        println("  dropped " + bad.size() + " impossible targets of " + ins.getAddress() + " " + ins);
    }

    // MOV R,imm before the jump, allowing ADD R,reg (the index) and unrelated instructions between.
    Long baseImmediate(Instruction jmp, Register r) {
        Register base = r.getBaseRegister();
        Instruction ins = jmp;
        for (int i = 0; i < 8; i++) {
            ins = getInstructionBefore(ins.getAddress());
            if (ins == null) return null;
            String m = ins.getMnemonicString();
            Object[] a = ins.getNumOperands() > 0 ? ins.getOpObjects(0) : new Object[0];
            Object[] b = ins.getNumOperands() > 1 ? ins.getOpObjects(1) : new Object[0];
            boolean writesBase = a.length == 1 && a[0] instanceof Register && ((Register) a[0]).getBaseRegister().equals(base);
            if (writesBase && m.equals("MOV") && b.length == 1 && b[0] instanceof Scalar && !ins.toString().contains("["))
                return ((Scalar) b[0]).getUnsignedValue();
            if (writesBase && m.equals("ADD") && b.length == 1 && b[0] instanceof Register) continue;
            for (Object o : ins.getResultObjects())
                if (o instanceof Register && ((Register) o).getBaseRegister().equals(base)) return null;
            if (ins.getFlowType().isJump() || ins.getFlowType().isTerminal()) return null;
        }
        return null;
    }

    Address sameSegment(Address a, long off) {
        SegmentedAddress sa = (SegmentedAddress) a;
        return ((SegmentedAddressSpace) sa.getAddressSpace()).getAddress(sa.getSegment(), (int) (off & 0xffff));
    }

    Set<Address> computedTargets(Instruction ins) {
        Set<Address> out = new TreeSet<>();
        for (Reference r : rm.getReferencesFrom(ins.getAddress()))
            if (r.getReferenceType().isComputed() && r.getReferenceType().isJump()) out.add(r.getToAddress());
        return out;
    }

    // Remove code that only a bogus table entry led to: instructions outside every function that
    // nothing else references. Flow from there is followed while the same holds.
    void clearOrphanFlow(Address start) {
        Deque<Address> work = new ArrayDeque<>();
        Set<Address> visited = new HashSet<>();
        work.push(start);
        while (!work.isEmpty()) {
            Address p = work.pop();
            if (!visited.add(p)) continue;
            Instruction ins = getInstructionAt(p);
            if (ins == null || getFunctionContaining(p) != null) continue;
            boolean outside = false;
            for (Reference r : rm.getReferencesTo(p))
                if (!visited.contains(r.getFromAddress()) && !r.getFromAddress().equals(p)) {
                    Instruction from = getInstructionAt(r.getFromAddress());
                    if (from == null || getFunctionContaining(from.getAddress()) != null || !visited.contains(from.getAddress())) outside = true;
                }
            Instruction prev = getInstructionBefore(p);
            if (!p.equals(start) && prev != null && !visited.contains(prev.getAddress())
                    && p.equals(prev.getFallThrough())) outside = true;
            if (outside && !p.equals(start)) continue;
            for (Address t : ins.getFlows()) if (t.isMemoryAddress()) work.push(t);
            if (ins.getFallThrough() != null) work.push(ins.getFallThrough());
        }
        int n = 0;
        for (Address p : visited) {
            Instruction ins = getInstructionAt(p);
            if (ins == null || getFunctionContaining(p) != null) continue;
            listing.clearCodeUnits(p, ins.getMaxAddress(), false);
            n++;
        }
        if (n > 0) { changes++; println("  cleared " + n + " bogus instructions from " + start); }
    }

    // Number of entries from a bounds check before the jump: CMP r,imm and a conditional jump
    // (JA/JBE/JG/JLE: imm+1, JAE/JB/JGE/JL: imm), following the index register back through
    // XCHG/MOV and scaling (ADD r,r / SHL r,n). 512 when there is none.
    int tableBound(Instruction jmp, Register idx) {
        Register base = idx.getBaseRegister();
        String cond = null;
        Instruction ins = jmp;
        for (int i = 0; i < 10; i++) {
            ins = getInstructionBefore(ins.getAddress());
            if (ins == null) break;
            String m = ins.getMnemonicString();
            if (cond == null && m.matches("J(A|BE|NBE|NA|AE|NB|NC|B|C|NAE|G|LE|NLE|NG|GE|NL|L|NGE)")) { cond = m; continue; }
            Object[] a = ins.getNumOperands() > 0 ? ins.getOpObjects(0) : new Object[0];
            Object[] b = ins.getNumOperands() > 1 ? ins.getOpObjects(1) : new Object[0];
            Register ra = a.length == 1 && a[0] instanceof Register ? ((Register) a[0]).getBaseRegister() : null;
            Register rb = b.length == 1 && b[0] instanceof Register ? ((Register) b[0]).getBaseRegister() : null;
            Long imm = b.length == 1 && b[0] instanceof Scalar ? ((Scalar) b[0]).getUnsignedValue() : null;
            if (cond != null && m.equals("CMP")) {
                if (base.equals(ra) && imm != null) {
                    long n = cond.matches("JA|JBE|JNBE|JNA|JG|JLE|JNLE|JNG") ? imm + 1 : imm;
                    return n > 0 && n <= 512 ? (int) n : 512;
                }
                return 512;
            }
            if (m.equals("XCHG") && ra != null && rb != null) {
                if (base.equals(ra)) base = rb; else if (base.equals(rb)) base = ra;
                continue;
            }
            if (m.equals("MOV") && base.equals(ra) && rb != null) { base = rb; continue; }
            if (m.equals("ADD") && base.equals(ra) && base.equals(rb)) continue;
            if (m.equals("SHL") && base.equals(ra) && imm != null && imm <= 3) continue;
            for (Object o : ins.getResultObjects())
                if (o instanceof Register && ((Register) o).getBaseRegister().equals(base)) return 512;
        }
        return 512;
    }

    // Read table entries until: the bound; the table reaches the first target that lies after it;
    // an instruction or a foreign reference at the next slot; a target outside the code block, in
    // the table, in the middle of an instruction, in other defined data, or not decodable.
    // Data defined at the table itself (analysis may have made it far too long) does not count.
    List<Address> scanTable(Instruction ins, Address tbl, int size, int max) throws Exception {
        List<Address> out = new ArrayList<>();
        MemoryBlock blk = mem.getBlock(ins.getAddress());    // targets
        MemoryBlock tblk = mem.getBlock(tbl);                // table (may be .data)
        Address ownEnd = ownTableEnd(ins, tbl, size);
        Address min = null;
        Address pos = tbl;
        boolean bounded = max < 512;
        for (int i = 0; i < max; i++) {
            if (!tblk.contains(pos) || !tblk.contains(pos.add(size - 1))) break;
            if (i > 0) {
                if (min != null && min.compareTo(tbl) > 0 && pos.compareTo(min) >= 0) break;
                if (bounded) { /* the bounds check decides; code over the table is bogus */ }
                else if (getInstructionContaining(pos) != null || getInstructionContaining(pos.add(size - 1)) != null) break;
                else
                {
                    boolean otherRef = false;
                    for (Reference r : rm.getReferencesTo(pos)) if (!r.getFromAddress().equals(ins.getAddress())) otherRef = true;
                    if (otherRef) break;
                }
            }
            long v = size == 4 ? (mem.getInt(pos) & 0xffffffffL) : (mem.getShort(pos) & 0xffffL);
            Address t;
            try { t = seg16 ? sameSegment(ins.getAddress(), v) : toAddr(v); } catch (Exception e) { break; }
            if (!blk.contains(t)) break;
            if (t.compareTo(tbl) >= 0 && t.compareTo(pos.add(size - 1)) <= 0) break;   // points into the table
            if (!seg16 && Math.abs(t.subtract(ins.getAddress())) > 0x10000) break;
            if (seg16 && Math.abs(t.subtract(ins.getAddress())) > 0x2000) break;
            Instruction at = getInstructionContaining(t);
            if (at != null && !at.getAddress().equals(t) && !(bounded && overlapsTable(at, tbl, max, size))) break;
            Data d = getDataContaining(t);
            boolean inOwn = ownEnd != null && t.compareTo(tbl) >= 0 && t.compareTo(ownEnd) <= 0;
            if (d != null && d.isDefined() && at == null && !inOwn) break;
            if (at == null) {
                try { if (pd.disassemble(t) == null) break; } catch (Exception e) { break; }
            }
            out.add(t);
            if (min == null || t.compareTo(min) < 0) min = t;
            pos = pos.add(size);
        }
        return out;
    }

    boolean overlapsTable(Instruction at, Address tbl, int n, int size) {
        Address end = tbl.add((long) n * size - 1);
        return at.getMaxAddress().compareTo(tbl) >= 0 && at.getMinAddress().compareTo(end) <= 0;
    }

    // End of the data analysis defined for this table: one array, or a run of entry-sized data
    // units from the table start up to one that another instruction refers to. Null if none.
    Address ownTableEnd(Instruction ins, Address tbl, int size) {
        Data d = getDataAt(tbl);
        if (d == null || !d.isDefined()) return null;
        if (d.getLength() != size) return d.getMaxAddress();
        Address end = d.getMaxAddress();
        while (true) {
            Data n = getDataAt(end.next());
            if (n == null || !n.isDefined() || n.getLength() != size) break;
            boolean foreign = false;
            for (Reference r : rm.getReferencesTo(n.getMinAddress()))
                if (!r.getFromAddress().equals(ins.getAddress()) && getInstructionAt(r.getFromAddress()) != null) foreign = true;
            if (foreign) break;
            end = n.getMaxAddress();
        }
        return end;
    }

    void applyTable(Instruction ins, Address tbl, int size, List<Address> targets, boolean bounded) throws Exception {
        Address end = tbl.add((long) targets.size() * size - 1);
        if (bounded) {                                      // code analysis made over the table
            for (Address a = tbl; a.compareTo(end) <= 0; a = a.next()) {
                Instruction bad = getInstructionContaining(a);
                if (bad == null || bad.getAddress().equals(ins.getAddress())) continue;
                println("  cleared instruction over table " + bad.getAddress() + " " + bad);
                listing.clearCodeUnits(bad.getMinAddress(), bad.getMaxAddress(), false);
            }
        }
        Address ownEnd = ownTableEnd(ins, tbl, size);
        Address clearEnd = ownEnd != null && ownEnd.compareTo(end) > 0 ? ownEnd : end;
        boolean clear = true;
        for (Address a = tbl; a.compareTo(end) <= 0; a = a.next()) {
            if (getInstructionContaining(a) != null) { clear = false; break; }
        }
        if (clear) {
            listing.clearCodeUnits(tbl, clearEnd, false);
            DataType dt = size == 4 ? new Pointer32DataType() : WordDataType.dataType;
            for (int i = 0; i < targets.size(); i++) {
                try { createData(tbl.add((long) i * size), dt); } catch (Exception e) { }
            }
        }
        Set<Address> uniq = new LinkedHashSet<>(targets);
        for (Address t : uniq) {
            if (getInstructionAt(t) == null) disassemble(t);
            rm.addMemoryReference(ins.getAddress(), t, RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0);
        }
        Function f = getFunctionContaining(ins.getAddress());
        if (f != null) {
            new JumpTable(ins.getAddress(), new ArrayList<>(uniq), true, 0).writeOverride(f);
            CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor);
        }
        changes++;
        println("  table " + tbl + " for " + ins.getAddress() + ": " + targets.size() + " entries, " + uniq.size() + " targets");
    }

    // Flows out of functions into bytes nobody disassembled (e.g. after bogus code was cleared).
    void danglingFlows() throws Exception {
        Set<Address> todo = new TreeSet<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.isExternal() || !isExec(f.getEntryPoint())) continue;
            for (Instruction ins : listing.getInstructions(f.getBody(), true)) {
                List<Address> next = new ArrayList<>();
                if (ins.getFallThrough() != null) next.add(ins.getFallThrough());
                if (!ins.getFlowType().isCall()) for (Address t : ins.getFlows()) next.add(t);
                for (Address t : next) {
                    if (!t.isMemoryAddress() || !isExec(t) || getInstructionAt(t) != null) continue;
                    if (getInstructionContaining(t) != null) continue;
                    Data d = getDataContaining(t);
                    if (d != null && d.isDefined()) continue;
                    try { if (u8(t) == 0 && u8(t.add(1)) == 0) continue; } catch (Exception e) { continue; }
                    todo.add(t);
                }
            }
        }
        for (Address t : todo) {
            if (getInstructionAt(t) != null) continue;
            disassemble(t);
            if (getInstructionAt(t) != null) { changes++; println("  disassembled dangling flow " + t); }
        }
    }

    // A switch case that became a function of its own (found before its parent) goes back into
    // the parent: only functions with default names, no calls to them, not entry points.
    void mergeCaseFunctions() throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        Map<Address, Address> merge = new TreeMap<>();      // case function entry -> parent entry
        for (Instruction ins : listing.getInstructions(true)) {
            if (!(ins.getFlowType().isJump() && ins.getFlowType().isComputed())) continue;
            Function f = getFunctionContaining(ins.getAddress());
            if (f == null) continue;
            for (Address t : computedTargets(ins)) {
                Function g = getFunctionAt(t);
                if (g == null || g.equals(f) || g.getSymbol().getSource() != SourceType.DEFAULT) continue;
                if (st.isExternalEntryPoint(t)) continue;
                boolean called = false;
                for (Reference in : rm.getReferencesTo(t)) if (in.getReferenceType().isCall()) called = true;
                if (!called) merge.putIfAbsent(t, f.getEntryPoint());
            }
        }
        for (Map.Entry<Address, Address> e : merge.entrySet()) {
            Function g = getFunctionAt(e.getKey()), f = getFunctionAt(e.getValue());
            if (g == null || f == null || g.equals(f)) continue;
            removeFunction(g);
            CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor);
            changes++;
            println("  merged case " + e.getKey() + " into " + f.getName());
        }
    }

    // A direct jump to an import (a function in an uninitialized block, e.g. NE's EXTERNAL) is a
    // tail call: override its flow to CALL_RETURN, so that the decompiler does not follow it.
    void importJumps() {
        for (Instruction ins : listing.getInstructions(true)) {
            FlowType ft = ins.getFlowType();
            if (!ft.isJump() || ft.isComputed() || ins.getFlowOverride() != FlowOverride.NONE) continue;
            for (Address t : ins.getFlows()) {
                MemoryBlock b = t.isMemoryAddress() ? mem.getBlock(t) : null;
                if (b == null || b.isInitialized()) continue;
                ins.setFlowOverride(FlowOverride.CALL_RETURN);
                changes++;
                println("  jump to import " + ins.getAddress() + " " + ins + ": call-return");
                break;
            }
        }
    }

    // A default-named function that only one other function falls or jumps into (no calls, no
    // address taken, not an entry point) is the tail of that function, made from an orphan run
    // before its owner was found. PE: only when the owner falls into it (a jump-only target may be
    // a compiler's tail call to a helper).
    void mergeTails() throws Exception {
        Map<Address, Address> merge = new TreeMap<>();      // tail entry -> owner entry
        for (Function g : currentProgram.getFunctionManager().getFunctions(true)) {
            if (g.isExternal() || !isTail(g)) continue;
            Address t = g.getEntryPoint();
            Set<Function> owners = new HashSet<>();
            boolean other = false;
            for (Reference r : rm.getReferencesTo(t)) {
                Function o = getFunctionContaining(r.getFromAddress());
                if (!r.getReferenceType().isJump() || o == null) { other = true; break; }
                if (!o.equals(g)) owners.add(o);
            }
            Instruction prev = getInstructionBefore(t);
            boolean fell = false;
            if (!other && prev != null && t.equals(prev.getFallThrough())) {
                Function o = getFunctionContaining(prev.getAddress());
                if (o == null) other = true;
                else if (!o.equals(g)) { owners.add(o); fell = true; }
            }
            if (other || owners.size() != 1 || (!seg16 && !fell)) continue;
            Function f = owners.iterator().next();
            if (f.isThunk()) continue;
            merge.put(t, f.getEntryPoint());
        }
        for (Map.Entry<Address, Address> e : merge.entrySet()) {
            Function g = getFunctionAt(e.getKey()), f = getFunctionAt(e.getValue());
            if (g == null || f == null || g.equals(f)) continue;
            removeFunction(g);
            CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor);
            changes++;
            println("  merged tail " + e.getKey() + " into " + f.getName());
        }
    }

    // A function nothing calls or takes the address of: default name, not an entry point.
    boolean isTail(Function g) {
        Address t = g.getEntryPoint();
        if (!isExec(t) || g.getSymbol().getSource() != SourceType.DEFAULT) return false;
        if (currentProgram.getSymbolTable().isExternalEntryPoint(t)) return false;
        for (Reference r : rm.getReferencesTo(t)) if (!r.getReferenceType().isJump()) return false;
        return true;
    }

    // ---- 2c. code addresses held in data or constants (16-bit)
    // Far pointers: an NE selector relocation in the data segment, with the offset in the word
    // before it (or, when both are stored as dwords, in the dword before it); a selector
    // relocation in an instruction, with the offset an immediate of a neighbouring instruction.
    // Near pointers: MOV r,imm / MOV [m],imm / PUSH imm with imm in the same code segment, and
    // any word of the data segment as an offset into any code segment (C runtime tables).
    // Only undefined bytes or code outside every function qualify, never padding; a guessed
    // pairing or a near pointer must also start after a return, a jump or padding (atBoundary).
    // flowCheck must agree; the code may fall into a function (an extra entry point).
    void codePointers() throws Exception {
        Map<Address, Address> cands = new LinkedHashMap<>();    // target -> where the pointer is
        Set<Address> needBoundary = new HashSet<>();
        Iterator<Relocation> it = currentProgram.getRelocationTable().getRelocations();
        while (it.hasNext()) {
            Relocation r = it.next();
            Address a = r.getAddress();
            MemoryBlock b = mem.getBlock(a);
            if (b == null || !b.isInitialized() || !(a instanceof SegmentedAddress)) continue;
            try {
                if (!b.isExecute()) {
                    int sel, off;
                    if (r.getType() == 3) { off = word(a); sel = word(a.add(2)); }
                    else if (r.getType() == 2) {
                        sel = word(a);
                        off = word(a.subtract(2));
                        if (off == 0 && word(a.add(2)) == 0) off = word(a.subtract(4));
                    } else continue;
                    Address t = codeAddress(sel, off);
                    if (t != null) cands.putIfAbsent(t, a);
                } else if (r.getType() == 2) {
                    Instruction ins = getInstructionContaining(a);
                    if (ins == null) continue;
                    int sel = word(a);
                    Instruction p = ins, q = ins;
                    for (int i = 0; i < 2; i++) {
                        if (p != null) p = getInstructionBefore(p.getAddress());
                        if (q != null) q = getInstructionAfter(q.getAddress());
                        for (Instruction n : new Instruction[] { p, q }) {
                            Long imm = n == null ? null : immediateSource(n);
                            Address t = imm == null || imm < 0x10 ? null : codeAddress(sel, imm.intValue());
                            if (t != null && !cands.containsKey(t)) { cands.put(t, n.getAddress()); needBoundary.add(t); }
                        }
                    }
                }
            } catch (MemoryAccessException e) { }
        }
        for (Instruction ins : listing.getInstructions(true)) {
            Long imm = immediateSource(ins);
            if (imm == null || imm < 0x10 || !(ins.getAddress() instanceof SegmentedAddress)) continue;
            Address t = sameSegment(ins.getAddress(), imm);
            if (!cands.containsKey(t)) { cands.put(t, ins.getAddress()); needBoundary.add(t); }
        }
        // near pointers kept in the data segment (no relocation): any word, any code segment
        MemoryBlock db = dgroup < 0 ? null : mem.getBlock(codeOrData(dgroup));
        if (db != null && db.isInitialized()) {
            byte[] d = new byte[(int) db.getSize()];
            db.getBytes(db.getStart(), d);
            for (MemoryBlock cb : mem.getBlocks()) {
                if (!cb.isExecute() || !cb.isInitialized() || !(cb.getStart() instanceof SegmentedAddress)) continue;
                int sel = ((SegmentedAddress) cb.getStart()).getSegment();
                for (int i = 0; i + 1 < d.length; i++) {
                    int v = (d[i] & 0xff) | (d[i + 1] & 0xff) << 8;
                    if (v < 0x10 || v >= cb.getSize()) continue;
                    Address t = codeAddress(sel, v);
                    if (t == null || cands.containsKey(t) || getFunctionContaining(t) != null || getInstructionContaining(t) != null) continue;
                    cands.put(t, db.getStart().add(i));
                    needBoundary.add(t);
                }
            }
        }
        for (Map.Entry<Address, Address> e : cands.entrySet()) {
            Address t = e.getKey(), from = e.getValue();
            if (!isExec(t) || getFunctionContaining(t) != null) continue;
            Instruction at = getInstructionContaining(t);
            if (at != null && !at.getAddress().equals(t)) continue;
            Data d = getDataContaining(t);
            if (d != null && d.isDefined()) continue;
            boolean guessed = needBoundary.contains(t);
            if (guessed && !atBoundary(t)) continue;
            int c0 = u8(t);
            if (c0 == 0 || c0 == 0x90 || c0 == 0xcc || nopFiller(t) > 0) continue;     // padding
            if (!flowCheck(t, FALL_ANY)) {
                if (getInstructionAt(t) != null || !guessed) println("  not code: pointer " + t + " at " + from);
                continue;
            }
            String why = !guessed ? "far pointer at " : isExec(from) ? "constant at " : "word in data at ";
            Function f = makeFunction(t, why + from);
            if (f == null) continue;
            int op = 0;
            Instruction src = getInstructionAt(from);
            if (src != null) {
                op = -1;
                for (int i = 0; i < src.getNumOperands() && op < 0; i++)
                    for (Object o : src.getOpObjects(i))
                        if (o instanceof Scalar && (((Scalar) o).getUnsignedValue() & 0xffff) == ((SegmentedAddress) t).getSegmentOffset()) op = i;
            }
            if (op >= 0) rm.addMemoryReference(from, t, RefType.DATA, SourceType.ANALYSIS, op);
            afterFunction(f);
        }
    }

    int word(Address a) throws MemoryAccessException { return mem.getShort(a) & 0xffff; }

    Address codeOrData(int sel) {
        return ((SegmentedAddressSpace) currentProgram.getAddressFactory().getDefaultAddressSpace()).getAddress(sel, 0);
    }

    // ---- last resort, once the passes converge: code that nothing references. In undefined
    // bytes, the first byte after padding that follows an instruction without fall-through (or,
    // 16-bit, defined data; PE .text also holds rdata), not at a block start, when flowCheck
    // accepts it; it may fall into a function at most 32 bytes on (an extra entry that sets a
    // register first). Returns functions made.
    int unreferencedCode() throws Exception {
        List<AddressRange> ranges = new ArrayList<>();
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isExecute() || !b.isInitialized()) continue;
            for (AddressRange r : listing.getUndefinedRanges(new AddressSet(b.getStart(), b.getEnd()), true, monitor))
                ranges.add(r);
        }
        int made = 0;
        for (AddressRange r : ranges) {
            Address a = r.getMinAddress();
            while (a.compareTo(r.getMaxAddress()) <= 0) {
                int nop = nopFiller(a), c = u8(a);
                if (nop > 0) { a = a.add(nop); continue; }
                if (c != 0 && c != 0x90 && c != 0xcc) break;
                a = a.next();
            }
            if (a.compareTo(r.getMaxAddress()) > 0) continue;
            if (!seg16 && matchesBytes(a, MSVC_SEH_SIG)) continue;
            if (!atBoundary(a, false, seg16) || looksLikeString(a) || (rm.hasReferencesTo(a) && !hasFlowRef(a))) continue;
            if (!flowCheck(a, FALL_NEAR)) continue;
            if (makeFunction(a, "unreferenced code") != null) made++;
        }
        println("unreferenced code: " + made + " functions");
        return made;
    }

    // sel:off when sel is the segment of an executable block
    Address codeAddress(int sel, int off) {
        try {
            SegmentedAddressSpace sp = (SegmentedAddressSpace) currentProgram.getAddressFactory().getDefaultAddressSpace();
            Address t = sp.getAddress(sel, off & 0xffff);
            MemoryBlock b = mem.getBlock(t);
            if (b == null || !b.isExecute() || ((SegmentedAddress) b.getStart()).getSegment() != sel) return null;
            return t;
        } catch (Exception e) { return null; }
    }

    // imm of MOV r,imm / MOV [m],imm / PUSH imm when it fits a 16-bit offset
    Long immediateSource(Instruction ins) {
        String m = ins.getMnemonicString();
        int op;
        if (m.equals("MOV") && ins.getNumOperands() == 2) op = 1;
        else if (m.equals("PUSH") && ins.getNumOperands() == 1) op = 0;
        else return null;
        if ((ins.getOperandType(op) & OperandType.SCALAR) == 0 || (ins.getOperandType(op) & OperandType.DYNAMIC) != 0) return null;
        Object[] o = ins.getOpObjects(op);
        if (o.length != 1 || !(o[0] instanceof Scalar)) return null;
        long v = ((Scalar) o[0]).getUnsignedValue();
        if (op == 1) {                                      // not a segment register load
            Object[] d = ins.getOpObjects(0);
            if (d.length == 1 && d[0] instanceof Register && ((Register) d[0]).getName().matches("[CDEFGS]S")) return null;
        }
        return v <= 0xffff ? v : null;
    }

    // At a block start, or after an instruction that does not fall through or defined data, with
    // only padding (00/90/CC) between. Undefined bytes that are not padding may be the rest of an
    // instruction (its immediate) that is not disassembled yet.
    boolean atBoundary(Address t) { return atBoundary(t, true, true); }

    boolean atBoundary(Address t, boolean blockStart, boolean afterData) {
        try {
            MemoryBlock b = mem.getBlock(t);
            Address p = t;
            for (int pad = 0; pad <= 64; pad++) {
                if (p.equals(b.getStart())) return blockStart;
                CodeUnit cu = listing.getCodeUnitContaining(p.subtract(1));
                if (cu instanceof Instruction) return ((Instruction) cu).getFallThrough() == null;
                if (cu instanceof Data && ((Data) cu).isDefined()) return afterData;
                int c = u8(p.subtract(1));
                if (c != 0 && c != 0x90 && c != 0xcc) return false;
                p = p.subtract(1);
            }
            return false;
        } catch (Exception e) { return false; }
    }

    void fixupAllBodies() throws Exception {
        List<Function> fs = new ArrayList<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) if (!f.isExternal()) fs.add(f);
        for (Function f : fs) {
            if (!isExec(f.getEntryPoint())) continue;
            AddressSetView before = f.getBody();
            try { CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor); } catch (Exception e) { }
            // body changes follow from other changes; two fragments may trade code back and
            // forth, so they do not count towards convergence
        }
    }

    // ---- 3. instruction runs outside functions
    void orphanRuns() {
        List<Address> starts = new ArrayList<>();
        FunctionManager fm = currentProgram.getFunctionManager();
        Address next = null;
        for (Instruction ins : listing.getInstructions(true)) {
            if (fm.getFunctionContaining(ins.getAddress()) != null) { next = null; continue; }
            if (next == null || !ins.getAddress().equals(next)) {
                // start of a run, unless something falls through into it
                Instruction prev = getInstructionBefore(ins.getAddress());
                boolean fallIn = prev != null && prev.getFallThrough() != null && prev.getFallThrough().equals(ins.getAddress())
                        && fm.getFunctionContaining(prev.getAddress()) == null;
                if (!fallIn) starts.add(ins.getAddress());
            }
            next = ins.getMaxAddress().next();
        }
        for (Address a : starts) {
            if (getFunctionContaining(a) != null) continue;
            boolean owned = false;
            for (Reference r : rm.getReferencesTo(a)) {
                if (!r.getReferenceType().isJump()) continue;
                Function owner = getFunctionContaining(r.getFromAddress());
                if (owner == null) continue;
                owned = true;
                try { CreateFunctionCmd.fixupFunctionBody(currentProgram, owner, monitor); } catch (Exception e) { }
            }
            if (!owned) makeFunction(a, "code outside functions");
        }
    }

    // ---- 4. undefined bytes in executable blocks
    void undefinedRanges() throws Exception {
        List<AddressRange> ranges = new ArrayList<>();
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isExecute() || !b.isInitialized()) continue;
            for (AddressRange r : listing.getUndefinedRanges(new AddressSet(b.getStart(), b.getEnd()), true, monitor))
                ranges.add(r);
        }
        for (AddressRange r : ranges) scanRange(r.getMinAddress(), r.getMaxAddress());
    }

    static final byte[] MSVC_SEH_SIG = "VC20XC00".getBytes();

    // Accept a start only after padding, after an instruction that does not fall through, or at a
    // Win16 prologue; then PseudoDisassembler must agree. After a new function, go on behind it.
    void scanRange(Address a, Address end) throws Exception {
        while (a != null && a.compareTo(end) <= 0) {
            CodeUnit cu = listing.getCodeUnitContaining(a);
            if (cu instanceof Instruction || (cu instanceof Data && ((Data) cu).isDefined())) {
                a = cu.getMaxAddress().next();
                continue;
            }
            Instruction before = getInstructionContaining(a.subtract(1));
            boolean boundary = before != null && before.getFallThrough() == null;
            int zeros = 0;
            while (a.compareTo(end) <= 0) {
                int c = u8(a);
                int nop = nopFiller(a);
                if (nop > 0) { a = a.add(nop); boundary = true; continue; }
                if (c != 0x90 && c != 0xcc && c != 0x00) break;
                if (c == 0) zeros++;
                // a single 00 before 16-bit code is more likely the first byte of a table
                if (c != 0 || !seg16 || zeros >= 2) boundary = true;
                a = a.next();
            }
            if (a.compareTo(end) > 0) return;
            cu = listing.getCodeUnitContaining(a);
            if (cu instanceof Instruction || (cu instanceof Data && ((Data) cu).isDefined())) continue;
            if (!seg16 && matchesBytes(a, MSVC_SEH_SIG)) { a = a.add(MSVC_SEH_SIG.length); boundary = true; }
            boolean prologue = seg16 && matchesPrologue(a);
            Function f = null;
            if ((rm.hasReferencesTo(a) && !hasFlowRef(a)) || (!prologue && looksLikeString(a))) {
                f = null;                                   // data that code reads, or text
            } else if (prologue) {
                f = makeFunction(a, "Win16 prologue");
            } else if (boundary && validSub(a, FALL_TAILS)) {
                f = makeFunction(a, "valid subroutine after padding/return");
            }
            if (f != null) { a = afterFunction(f); continue; }
            if (!seg16) return;
            // 16-bit: look for a prologue further in the range
            Address p = a.next();
            while (p != null && p.compareTo(end) <= 0 && !matchesPrologue(p)) p = p.next();
            if (p == null || p.compareTo(end) > 0) return;
            f = makeFunction(p, "Win16 prologue inside undefined range");
            if (f == null) return;
            a = afterFunction(f);
        }
    }

    // Recover the new function's switch tables first, so that their cases join it instead of
    // being picked up as separate functions; continue the scan behind its body.
    Address afterFunction(Function f) throws Exception {
        jumpTables(f.getBody());
        CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor);
        return f.getBody().getMaxAddress().next();
    }

    // Multi-byte NOPs that MASM/MSVC use to align code (mov eax,eax / cs: mov eax,eax / lea ...).
    static final int[][] NOPS = {
        {0x2e, 0x8b, 0xc0}, {0x8b, 0xc0}, {0x8b, 0xff}, {0x8d, 0x49, 0x00}, {0x8d, 0x40, 0x00},
        {0x8d, 0x64, 0x24, 0x00}, {0x8d, 0xa4, 0x24, 0x00, 0x00, 0x00, 0x00}, {0x8d, 0x9b, 0x00, 0x00, 0x00, 0x00},
    };

    int nopFiller(Address a) {
        try {
            outer:
            for (int[] p : NOPS) {
                for (int i = 0; i < p.length; i++) if (u8(a.add(i)) != p[i]) continue outer;
                return p.length;
            }
        } catch (Exception e) { }
        return 0;
    }

    boolean matchesBytes(Address a, byte[] sig) {
        try {
            for (int i = 0; i < sig.length; i++) if (mem.getByte(a.add(i)) != sig[i]) return false;
            return true;
        } catch (Exception e) { return false; }
    }

    boolean hasFlowRef(Address a) {
        for (Reference r : rm.getReferencesTo(a)) if (r.getReferenceType().isFlow()) return true;
        return false;
    }

    boolean matchesPrologue(Address a) {
        try {
            outer:
            for (int[] p : PROLOGUES16) {
                for (int i = 0; i < p.length; i++) if (u8(a.add(i)) != p[i]) continue outer;
                return true;
            }
        } catch (Exception e) { }
        return false;
    }

    // NUL-terminated text: at least 2 chars after a NUL byte, or at least 6 anywhere
    boolean looksLikeString(Address a) {
        try {
            boolean afterNul = u8(a.subtract(1)) == 0;
            int n = 0;
            while (n < 256) {
                int c = u8(a.add(n));
                if (c == 0) break;
                if (!(c >= 0x20 && c < 0x7f) && c != 9 && c != 10 && c != 13) return false;
                n++;
            }
            return n >= 6 || (afterNul && n >= 2);
        } catch (Exception e) { return false; }
    }

    boolean validSub(Address a, int fallIn) {
        try { return flowCheck(a, fallIn); } catch (Exception e) { return false; }
    }

    // Privileged instructions never appear in ring-3 16-bit driver code.
    static final String IMPLAUSIBLE16 = "HLT|LGDT|LIDT|LLDT|LTR|CLTS|LMSW|INTO";

    // Follow every path from a (fall-through and jumps, not into calls). Reject on undecodable
    // bytes, 00 00 (data run as ADD [r],AL), an implausible instruction, a jump into the middle of
    // an instruction or into defined data, or a call outside code. Accept when all paths end.
    // A jump to an import (uninitialized block) ends a path. Falling into a function entry fails
    // (a table in front of a function), except: FALL_TAILS into a tail (isTail), FALL_ANY into any
    // function, FALL_NEAR into any function at most 32 bytes from a (a short extra entry).
    static final int FALL_NONE = 0, FALL_TAILS = 1, FALL_ANY = 2, FALL_NEAR = 3;

    boolean flowCheck(Address a, int fallIn) {
        Deque<Address> work = new ArrayDeque<>();
        Set<Address> seen = new HashSet<>();
        Set<Address> fallIns = new HashSet<>();
        work.push(a);
        int n = 0;
        while (!work.isEmpty()) {
            Address p = work.pop();
            if (!seen.add(p)) continue;
            Instruction ex = getInstructionContaining(p);
            if (ex != null) {
                if (!ex.getAddress().equals(p)) return false;
                // falling (not jumping) into a function entry: a table in front of a function
                Function g = fallIns.contains(p) ? getFunctionAt(p) : null;
                if (g != null) {
                    boolean ok = fallIn == FALL_ANY || (fallIn == FALL_TAILS && isTail(g))
                            || (fallIn == FALL_NEAR && p.subtract(a) <= 32);
                    if (!ok) return false;
                }
                continue;
            }
            Data d = getDataContaining(p);
            if (d != null && d.isDefined()) return false;
            if (!isExec(p)) return false;
            ghidra.app.util.PseudoInstruction ins;
            try {
                if (u8(p) == 0 && u8(p.add(1)) == 0) return false;
                ins = pd.disassemble(p);
            } catch (Exception e) { return false; }
            if (ins == null) return false;
            if (++n > 2000) return false;
            String m = ins.getMnemonicString();
            if (m.matches(seg16 ? IMPLAUSIBLE16 : IMPLAUSIBLE32)) return false;
            if (hasRepPrefix(ins) && !m.matches("(REP\\S* )?(MOVS|STOS|LODS|SCAS|CMPS|INS|OUTS)[BWDQ]?(\\.REP\\S*)?")) return false;
            if (!seg16 && (m.equals("PUSH") || m.equals("POP")) && ins.toString().matches("(PUSH|POP) (CS|DS|ES|SS)")) return false;
            for (Address t : ins.getFlows()) {
                if (ins.getFlowType().isCall()) {
                    if (t.isMemoryAddress() && !isExec(t) && mem.getBlock(t) != null && mem.getBlock(t).isInitialized()) return false;
                } else if (t.isMemoryAddress()) {
                    MemoryBlock tb = mem.getBlock(t);
                    if (tb != null && !tb.isInitialized()) continue;      // jump to an import
                    work.push(t);
                }
            }
            if (ins.getFallThrough() != null) { work.push(ins.getFallThrough()); fallIns.add(ins.getFallThrough()); }
        }
        return n > 0;
    }

    // F2/F3 among the prefix bytes (prefixes: 26 2E 36 3E 64 65 66 67 F0 F2 F3)
    static boolean hasRepPrefix(ghidra.app.util.PseudoInstruction ins) {
        try {
            byte[] b = ins.getBytes();
            for (byte x : b) {
                int c = x & 0xff;
                if (c == 0xf2 || c == 0xf3) return true;
                if (!(c == 0x26 || c == 0x2e || c == 0x36 || c == 0x3e || c == 0x64 || c == 0x65 || c == 0x66 || c == 0x67 || c == 0xf0)) return false;
            }
        } catch (Exception e) { }
        return false;
    }

    // Instructions MSVC never emits in 32-bit user-mode code; seeing one on the straight-line path
    // from a candidate means it is data (e.g. GUIDs in merged .rdata). Same list in FixupFunctions.
    static final String IMPLAUSIBLE32 =
        "IRET|IRETD|HLT|ARPL|BOUND|INTO|AAA|AAS|AAD|AAM|DAA|DAS|SALC|LDS|LES|RETF|CALLF|JMPF|LGDT|LIDT|LLDT|LTR|CLTS";

    static boolean plausible32(PseudoDisassembler pd, Address a) {
        Address p = a;
        for (int i = 0; i < 200; i++) {
            ghidra.app.util.PseudoInstruction ins;
            try { ins = pd.disassemble(p); } catch (Exception e) { return false; }
            if (ins == null) return false;
            String m = ins.getMnemonicString();
            if (m.matches(IMPLAUSIBLE32)) return false;
            if ((m.equals("PUSH") || m.equals("POP")) && ins.toString().matches("(PUSH|POP) (CS|DS|ES|SS)")) return false;
            if (ins.getFallThrough() == null) return true;
            p = ins.getFallThrough();
        }
        return true;
    }

    // ---- 5. decompile everything, repair failures
    void decompileAll() throws Exception {
        DecompInterface di = new DecompInterface();
        di.setOptions(new DecompileOptions());
        di.toggleCCode(true);
        di.setSimplificationStyle("decompile");
        di.openProgram(currentProgram);
        List<Function> fs = new ArrayList<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true))
            if (!f.isExternal() && isExec(f.getEntryPoint())) fs.add(f);
        int ok = 0, failed = 0, reset = 0, overrides = 0;
        for (Function f : fs) {
            if (monitor.isCancelled()) break;
            boolean didReset = false, didOverride = false;
            DecompileResults r = null;
            for (int attempt = 0; attempt < 4; attempt++) {
                r = di.decompileFunction(f, 300, monitor);
                if (!r.decompileCompleted()) {
                    if (didReset) break;
                    resetSignature(f);
                    didReset = true; reset++;
                    println("  reset signature " + f.getEntryPoint() + " " + f.getName() + ": " + oneLine(r.getErrorMessage()));
                    continue;
                }
                String c = r.getDecompiledFunction().getC();
                if (didOverride || !(c.contains("Could not recover jumptable") || c.contains("halt_baddata"))) break;
                int n = writeOverrides(f);
                didOverride = true;
                if (n == 0) break;
                overrides += n;
            }
            if (r != null && r.decompileCompleted()) ok++;
            else { failed++; println("  STILL FAILING " + f.getEntryPoint() + " " + f.getName() + ": " + oneLine(r == null ? "" : r.getErrorMessage())); }
        }
        di.dispose();
        println("decompiled " + ok + ", failed " + failed + ", signatures reset " + reset + ", jump table overrides " + overrides);
    }

    // Computed jumps the decompiler meets: those in the body and those in code that the function
    // reaches by jumps or fall-through but that lies in another function's body (shared tails).
    // The decompiler follows such flow; an override stored only in the owner does not apply.
    int writeOverrides(Function f) {
        Set<Instruction> jumps = new LinkedHashSet<>();
        for (Instruction ins : listing.getInstructions(f.getBody(), true))
            if (ins.getFlowType().isJump() && ins.getFlowType().isComputed()) jumps.add(ins);
        Deque<Address> work = new ArrayDeque<>();
        Set<Address> seen = new HashSet<>();
        work.push(f.getEntryPoint());
        while (!work.isEmpty() && seen.size() < 50000) {
            Address p = work.pop();
            if (!seen.add(p)) continue;
            if (!p.equals(f.getEntryPoint()) && getFunctionAt(p) != null) continue;   // tail call
            Instruction ins = getInstructionAt(p);
            if (ins == null) continue;
            boolean computed = ins.getFlowType().isJump() && ins.getFlowType().isComputed();
            if (computed) { jumps.add(ins); work.addAll(computedTargets(ins)); }
            if (ins.getFallThrough() != null) work.push(ins.getFallThrough());
            if (!ins.getFlowType().isCall()) for (Address t : ins.getFlows()) if (t.isMemoryAddress()) work.push(t);
        }
        int n = 0;
        for (Instruction ins : jumps) {
            ArrayList<Address> targets = new ArrayList<>();
            for (Reference r : rm.getReferencesFrom(ins.getAddress()))
                if (r.getReferenceType().isComputed() && r.getReferenceType().isJump()) targets.add(r.getToAddress());
            if (targets.isEmpty() || targets.stream().anyMatch(t -> !isExec(t))) continue;   // imports, not tables
            try {
                writeJumpOverride(f, ins.getAddress(), targets);
                n++;
                println("  override " + ins.getAddress() + " in " + f.getName() + ": " + targets.size() + " targets");
            } catch (Exception e) { println("  override failed " + ins.getAddress() + ": " + e.getMessage()); }
        }
        if (n > 0) try { CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor); } catch (Exception e) { }
        return n;
    }

    // JumpTable.writeOverride without its check that the jump lies in the function body: the same
    // labels (override/jmp_<addr>: switch, case_N) that the decompiler reads for the function.
    void writeJumpOverride(Function f, Address jmp, List<Address> targets) throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        Namespace space = HighFunction.findCreateOverrideSpace(f);
        Namespace ns = HighFunction.findCreateNamespace(st, space, "jmp_" + jmp);
        if (!HighFunction.clearNamespace(st, ns)) throw new Exception("override namespace holds other symbols");
        HighFunction.createLabelSymbol(st, jmp, "switch", ns, SourceType.USER_DEFINED, false);
        for (int i = 0; i < targets.size(); i++)
            HighFunction.createLabelSymbol(st, targets.get(i), "case_" + i, ns, SourceType.USER_DEFINED, false);
    }

    void resetSignature(Function f) throws Exception {
        f.setCustomVariableStorage(false);
        f.updateFunction(null, new ReturnParameterImpl(DataType.DEFAULT, currentProgram), new ArrayList<Parameter>(),
                FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.DEFAULT);
        f.setSignatureSource(SourceType.DEFAULT);
    }

    static String oneLine(String s) { return s == null ? "" : s.replaceAll("\\s+", " ").trim(); }
}
