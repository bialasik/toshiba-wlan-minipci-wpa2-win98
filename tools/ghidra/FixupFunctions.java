// Create functions at code pointers that auto-analysis missed:
//  - immediate operands pointing into an executable block (callback tables built in code)
//  - dwords in initialized non-executable blocks pointing into an executable block
// Candidates that look like data (strings, zeros, or code MSVC never emits, see RepairCode)
// and have no call/jump to them are skipped.
// Optional args: extra hex addresses to force as function starts.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import java.util.*;

public class FixupFunctions extends GhidraScript {
    AddressSetView exec;
    int skipped;
    boolean seg16;
    ghidra.app.util.PseudoDisassembler pd;

    boolean isExec(Address a) { return a != null && exec.contains(a); }

    boolean hasFlowRef(Address a) {
        for (Reference r : currentProgram.getReferenceManager().getReferencesTo(a))
            if (r.getReferenceType().isFlow()) return true;
        return false;
    }

    // MSVC merges read-only data into .text: pointers to CRT strings ("_yn", "sqrt", "...")
    // and zero-filled constants must not become functions.
    boolean looksLikeData(Address a) {
        try {
            Memory mem = currentProgram.getMemory();
            int b0 = mem.getByte(a) & 0xff, b1 = mem.getByte(a.add(1)) & 0xff;
            if (b0 == 0 && b1 == 0) return true;
            if ((mem.getByte(a.subtract(1)) & 0xff) != 0) return false;
            int n = 0;
            while (n < 256) {
                int c = mem.getByte(a.add(n)) & 0xff;
                if (c == 0) break;
                if (!(c >= 0x20 && c < 0x7f) && c != 9 && c != 10 && c != 13) return false;
                n++;
            }
            return n >= 2;
        } catch (Exception e) {
            return false;
        }
    }

    // Same test as RepairCode.plausible32: instructions MSVC never emits in 32-bit user code
    // (GUIDs and other merged .rdata disassemble into these).
    static final String IMPLAUSIBLE32 =
        "IRET|IRETD|HLT|ARPL|BOUND|INTO|AAA|AAS|AAD|AAM|DAA|DAS|SALC|LDS|LES|RETF|CALLF|JMPF|LGDT|LIDT|LLDT|LTR|CLTS";

    boolean plausible32(Address a) {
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

    int tryCreate(Address a) throws Exception {
        if (!isExec(a)) return 0;
        if (getFunctionAt(a) != null) return 0;
        if (!hasFlowRef(a) && (looksLikeData(a) || (!seg16 && !plausible32(a)))) {
            skipped++;
            return 0;
        }
        Function containing = getFunctionContaining(a);
        if (containing != null && !containing.getEntryPoint().equals(a)) {
            // pointer into the middle of an existing function: only accept if no instruction overlaps oddly
            Instruction ins = getInstructionAt(a);
            if (ins == null) return 0;
        }
        if (getInstructionAt(a) == null) {
            if (getDataAt(a) != null && getDataAt(a).isDefined()) return 0;
            if (!disassemble(a)) return 0;
        }
        Function f = createFunction(a, null);
        return f != null ? 1 : 0;
    }

    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        AddressSet ex = new AddressSet();
        for (MemoryBlock b : mem.getBlocks()) if (b.isExecute()) ex.add(b.getStart(), b.getEnd());
        exec = ex;
        pd = new ghidra.app.util.PseudoDisassembler(currentProgram);
        seg16 = currentProgram.getAddressFactory().getDefaultAddressSpace() instanceof SegmentedAddressSpace;
        Set<Address> cand = new TreeSet<>();
        AddressFactory af = currentProgram.getAddressFactory();
        AddressSpace sp = af.getDefaultAddressSpace();
        for (String s : getScriptArgs()) cand.add(sp.getAddress(Long.parseLong(s.replace("0x", ""), 16)));
        // immediates in code
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            String mn = ins.getMnemonicString();
            if (mn.startsWith("CALL") || mn.startsWith("J")) continue;
            for (int i = 0; i < ins.getNumOperands(); i++) {
                for (Object o : ins.getOpObjects(i)) {
                    if (o instanceof Scalar) {
                        long v = ((Scalar) o).getUnsignedValue();
                        try {
                            Address a = sp.getAddress(v);
                            if (isExec(a)) cand.add(a);
                        } catch (Exception e) { }
                    }
                }
            }
        }
        // pointers in data blocks
        for (MemoryBlock b : mem.getBlocks()) {
            if (b.isExecute() || !b.isInitialized()) continue;
            Address p = b.getStart();
            while (p.add(3).compareTo(b.getEnd()) <= 0) {
                try {
                    long v = mem.getInt(p) & 0xffffffffL;
                    Address a = sp.getAddress(v);
                    if (isExec(a)) cand.add(a);
                } catch (Exception e) { }
                p = p.add(4);
            }
        }
        int made = 0;
        for (Address a : cand) {
            try { made += tryCreate(a); } catch (Exception e) { }
        }
        println("candidates " + cand.size() + ", functions created " + made + ", data skipped " + skipped);
    }
}
