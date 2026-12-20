// Prepare a flattened Windows 9x VxD (tools/le2flat.py output, raw import as x86:LE:32 at the
// base the flattener used) for analysis.
// Usage (headless postScript, import with -noanalysis): VxdSetup.java <ddb_hex> <code_start_hex> <code_end_hex>
//
// VxD code calls system services with INT 20h followed by a dword service id (device id in the
// high word, service number in the low word, bit 15 = VxDJmp). The loader patches these at run
// time; statically they break disassembly. The script disassembles from the DDB control procedure
// one instruction at a time, and replaces each INT 20h + id with CALL/JMP dword [slot], where the
// slot sits in a new block "vxdsvc" and is labelled VxD_<device>_<service>. Code reached only
// through pointers (dispatch tables filled at init) is found from absolute addresses in operands
// and in data, then the normal auto-analysis runs.
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import java.util.*;

public class VxdSetup extends GhidraScript {
    private AddressSpace space;
    private long codeStart, codeEnd;
    private Address slotBase;
    private final Map<Long, Address> slots = new TreeMap<>();
    private final Deque<Address> work = new ArrayDeque<>();
    private final Set<Address> funcStarts = new TreeSet<>();
    private int patched;

    private Address a(long v) { return space.getAddress(v); }

    private boolean inCode(long v) { return v >= codeStart && v < codeEnd; }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long ddb = Long.parseLong(args[0], 16);
        codeStart = Long.parseLong(args[1], 16);
        codeEnd = Long.parseLong(args[2], 16);
        space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Memory mem = currentProgram.getMemory();

        // slot block after the image
        long top = mem.getMaxAddress().getOffset() + 1;
        slotBase = a((top + 0xFFFF) & ~0xFFFFL);
        MemoryBlock blk = mem.createInitializedBlock("vxdsvc", slotBase, 0x1000, (byte) 0, monitor, false);
        blk.setWrite(false);

        // DDB
        createLabel(a(ddb), "DDB", true);
        long ctrl = mem.getInt(a(ddb + 0x18)) & 0xFFFFFFFFL;
        seed(ctrl, "VxD_Control_Proc");
        long v86 = mem.getInt(a(ddb + 0x1C)) & 0xFFFFFFFFL;
        long pm = mem.getInt(a(ddb + 0x20)) & 0xFFFFFFFFL;
        if (v86 != 0) seed(v86, "VxD_V86_API_Proc");
        if (pm != 0) seed(pm, "VxD_PM_API_Proc");
        long svc = mem.getInt(a(ddb + 0x30)) & 0xFFFFFFFFL;
        long nsvc = mem.getInt(a(ddb + 0x34)) & 0xFFFFFFFFL;
        for (int i = 0; svc != 0 && i < nsvc && i < 256; i++) {
            seed(mem.getInt(a(svc + 4L * i)) & 0xFFFFFFFFL, String.format("VxD_Service_%02x", i));
        }

        for (int round = 0; round < 20; round++) {
            int before = funcStarts.size();
            drain();
            scanPointers();
            drain();
            if (funcStarts.size() == before && work.isEmpty()) {
                scanOrphans();
                drain();
                if (funcStarts.size() == before) break;
            }
        }
        for (Address f : funcStarts) {
            if (getFunctionAt(f) == null && getInstructionAt(f) != null && !fallenInto(f)) createFunction(f, null);
        }
        analyzeAll(currentProgram);
        // auto-analysis may reach new code with unpatched INT 20h: clear the call and the bytes
        // that were decoded from the service id, patch, disassemble again, analyse again
        int left = 0;
        for (int round = 0; round < 10; round++) {
            List<Address> found = new ArrayList<>();
            for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
                if (isInt20(ins)) found.add(ins.getAddress());
            }
            left = found.size();
            if (found.isEmpty()) break;
            for (Address at : found) {
                Instruction last = getInstructionContaining(at.add(5));
                Address end = last != null ? last.getMaxAddress() : at.add(5);
                clearListing(at, end);
                work.add(at);
            }
            drain();
            for (Address at : found) {
                Instruction ins = getInstructionAt(at);
                Address ft = ins != null ? ins.getFallThrough() : null;
                if (ft != null) disassemble(ft);
            }
            analyzeAll(currentProgram);
        }
        // auto-analysis also turns pushed data addresses (names, tables) into functions: drop
        // functions nothing calls whose first bytes look like data, and the code under them
        int dropped = 0;
        List<Function> bogus = new ArrayList<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            Address e = f.getEntryPoint();
            if (!inCode(e.getOffset()) || !looksLikeData(e)) continue;
            boolean called = false;
            for (ghidra.program.model.symbol.Reference r : getReferencesTo(e)) {
                called |= r.getReferenceType().isFlow();
            }
            if (!called) bogus.add(f);
        }
        for (Function f : bogus) {
            AddressSetView body = f.getBody();
            removeFunction(f);
            clearListing(body);
            dropped++;
        }
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            ghidra.app.cmd.function.CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor);
        }
        if (dropped > 0) println("VxdSetup: dropped " + dropped + " functions on data");
        println("VxdSetup: patched " + patched + " service calls, " + slots.size() + " distinct services, "
                + funcStarts.size() + " pointer/seed entries, unpatched INT 20h left: " + left);
    }

    private void seed(long v, String name) throws Exception {
        if (!inCode(v)) return;
        Address t = a(v);
        if (name != null) createLabel(t, name, true);
        funcStarts.add(t);
        work.add(t);
    }

    private boolean isInt20(Instruction ins) {
        return ins.getMnemonicString().equals("INT") && ins.getNumOperands() == 1
                && ins.getScalar(0) != null && ins.getScalar(0).getUnsignedValue() == 0x20;
    }

    private Address slotFor(long id) throws Exception {
        long key = id & ~0x8000L;
        Address s = slots.get(key);
        if (s == null) {
            // slot (pointer) in the first half of the block, a one-byte RET stub per service in the
            // second half, so that the decompiler shows a call to a named function
            String name = String.format("VxD_%04x_%04x", key >>> 16, key & 0xFFFF);
            s = slotBase.add(4L * slots.size());
            Address stub = slotBase.add(0x800 + 4L * slots.size());
            slots.put(key, s);
            Memory mem = currentProgram.getMemory();
            mem.setByte(stub, (byte) 0xC3);
            long sv = stub.getOffset();
            mem.setInt(s, (int) sv);
            createData(s, ghidra.program.model.data.PointerDataType.dataType);
            createLabel(s, "PTR_" + name, true);
            disassemble(stub);
            createFunction(stub, name);
        }
        return s;
    }

    /** Disassemble one instruction at a time from the work list, patching INT 20h on the way. */
    private void drain() throws Exception {
        Listing lst = currentProgram.getListing();
        Memory mem = currentProgram.getMemory();
        while (!work.isEmpty()) {
            monitor.checkCancelled();
            Address at = work.pop();
            if (!inCode(at.getOffset())) continue;
            if (lst.getInstructionAt(at) != null) continue;
            if (lst.getInstructionContaining(at) != null || lst.getDefinedDataContaining(at) != null) continue;
            if ((mem.getByte(at) & 0xFF) == 0xCD && (mem.getByte(at.add(1)) & 0xFF) == 0x20) {
                long id = mem.getInt(at.add(2)) & 0xFFFFFFFFL;
                Address s = slotFor(id);
                boolean jmp = (id & 0x8000L) != 0;
                byte[] nb = new byte[6];
                nb[0] = (byte) 0xFF;
                nb[1] = (byte) (jmp ? 0x25 : 0x15);
                long sv = s.getOffset();
                for (int i = 0; i < 4; i++) nb[2 + i] = (byte) (sv >>> (8 * i));
                mem.setBytes(at, nb);
                setEOLComment(at, String.format("%s device %04x service %04x",
                        jmp ? "VxDJmp" : "VxDCall", id >>> 16, id & 0x7FFF));
                patched++;
            }
            DisassembleCommand cmd = new DisassembleCommand(at, new AddressSet(at), false);
            cmd.applyTo(currentProgram, monitor);
            Instruction ins = lst.getInstructionAt(at);
            if (ins == null) continue;
            for (Address f : ins.getFlows()) {
                if (inCode(f.getOffset())) {
                    work.add(f);
                    if (ins.getFlowType().isCall()) funcStarts.add(f);
                }
            }
            Address ft = ins.getFallThrough();
            if (ft != null) work.add(ft);
            // jump tables: JMP dword [table + reg*4]
            if (ins.getFlowType().isJump() && ins.getFlowType().isComputed()) {
                for (int op = 0; op < ins.getNumOperands(); op++) {
                    for (Object o : ins.getOpObjects(op)) {
                        if (o instanceof Scalar) {
                            long t = ((Scalar) o).getUnsignedValue();
                            for (int i = 0; i < 256; i++) {
                                Address e = a(t + 4L * i);
                                if (!mem.contains(e)) break;
                                long v = mem.getInt(e) & 0xFFFFFFFFL;
                                if (!inCode(v)) break;
                                work.add(a(v));
                            }
                        }
                    }
                }
            }
        }
    }

    /** Absolute code addresses in instruction operands (MOV [x], imm; PUSH imm) and in data dwords. */
    private void scanPointers() throws Exception {
        Listing lst = currentProgram.getListing();
        Memory mem = currentProgram.getMemory();
        for (Instruction ins : lst.getInstructions(true)) {
            String m = ins.getMnemonicString();
            if (!(m.equals("MOV") || m.equals("PUSH") || m.equals("LEA"))) continue;
            int op = ins.getNumOperands() - 1;
            Scalar s = ins.getScalar(op);
            if (s == null) continue;
            long v = s.getUnsignedValue();
            if (inCode(v) && plausibleEntry(a(v))) {
                funcStarts.add(a(v));
                work.add(a(v));
            }
        }
        // data objects (everything outside the code range, inside the image)
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized() || b.getName().equals("vxdsvc")) continue;
            for (long p = b.getStart().getOffset(); p + 4 <= b.getEnd().getOffset() + 1; p += 4) {
                if (inCode(p)) continue;
                long v = mem.getInt(a(p)) & 0xFFFFFFFFL;
                if (inCode(v) && plausibleEntry(a(v))) {
                    funcStarts.add(a(v));
                    work.add(a(v));
                }
            }
        }
    }

    /** Data the code points at: zero-filled variables, small dwords, text (messages, registry names). */
    private boolean looksLikeData(Address t) throws Exception {
        byte[] head = new byte[6];
        currentProgram.getMemory().getBytes(t, head);
        if (head[0] == 0 && head[1] == 0) return true;
        if (head[1] == 0 && head[2] == 0 && head[3] == 0) return true;
        boolean text = true;
        for (byte h : head) text &= h >= 0x20 && h < 0x7F;
        return text;
    }

    /** Code nothing points at: a service call or a frame prologue right after a return, a jump or padding. */
    private void scanOrphans() throws Exception {
        Listing lst = currentProgram.getListing();
        Memory mem = currentProgram.getMemory();
        for (long p = codeStart; p + 6 <= codeEnd; p++) {
            Address t = a(p);
            if (!mem.contains(t) || slotBase.getOffset() <= p) break;
            if (lst.getCodeUnitContaining(t) instanceof Instruction) continue;
            if (lst.getDefinedDataContaining(t) != null) continue;
            int b0 = mem.getByte(t) & 0xFF, b1 = mem.getByte(t.add(1)) & 0xFF, b2 = mem.getByte(t.add(2)) & 0xFF;
            if (p == codeStart) continue;
            Instruction prev = lst.getInstructionContaining(t.subtract(1));
            boolean after = prev != null && prev.getMaxAddress().equals(t.subtract(1)) && prev.getFallThrough() == null;
            boolean start = (b0 == 0xCD && b1 == 0x20) || (b0 == 0x55 && b1 == 0x8B && b2 == 0xEC);
            if (!start && after && (prev.getFlowType().isTerminal()
                    || (prev.getFlowType().isJump() && prev.getFlowType().isComputed()))) {
                // code that directly follows a return or an indirect jump (service wrappers that
                // pop their arguments and end with JMP reg), unless it is padding, data or a table
                // of code pointers. Not after a direct JMP: inside functions that is dead code.
                long dw = mem.getInt(t) & 0xFFFFFFFFL;
                start = b0 != 0xCC && b0 != 0x90 && !looksLikeData(t) && !inCode(dw);
            }
            if (!start) continue;
            int pb = mem.getByte(t.subtract(1)) & 0xFF;
            if (after || pb == 0xCC || pb == 0x90 || pb == 0xC3) {
                funcStarts.add(t);
                work.add(t);
                drain();   // so that the next candidate sees this code as its predecessor
            }
        }
    }

    /** The previous instruction falls through to t: t is inside a flow, not a function entry. */
    private boolean fallenInto(Address t) {
        Instruction pi = currentProgram.getListing().getInstructionBefore(t);
        return pi != null && t.equals(pi.getFallThrough());
    }

    /** An entry point follows padding or the end of other code, and does not start inside an instruction. */
    private boolean plausibleEntry(Address t) throws Exception {
        Listing lst = currentProgram.getListing();
        if (lst.getInstructionAt(t) != null) return !fallenInto(t);
        if (lst.getInstructionContaining(t) != null || lst.getDefinedDataContaining(t) != null) return false;
        if (looksLikeData(t)) return false;
        if (t.getOffset() == codeStart) return true;
        Memory mem = currentProgram.getMemory();
        Address p = t.subtract(1);
        int pad = 0;
        while (pad < 16 && inCode(p.getOffset())) {
            int b = mem.getByte(p) & 0xFF;
            if (b == 0x90 || b == 0xCC || b == 0x00) { pad++; p = p.subtract(1); continue; }
            break;
        }
        Instruction prev = lst.getInstructionContaining(p);
        if (prev == null) return pad > 0;
        if (!prev.getMaxAddress().equals(p)) return false;
        return pad > 0 || prev.getFallThrough() == null;
    }
}
