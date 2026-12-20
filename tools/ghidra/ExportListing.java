// Export a full disassembly listing (with function labels) and a reference table.
// Usage (headless postScript): ExportListing.java <outdir>
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;
import java.io.*;

public class ExportListing extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = args.length > 0 ? args[0] : "/tmp";
        String base = currentProgram.getName();
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();
        PrintWriter asm = new PrintWriter(new FileWriter(new File(outDir, base + ".asm")));
        PrintWriter refs = new PrintWriter(new FileWriter(new File(outDir, base + ".refs.tsv")));
        refs.println("from\tfunc\tto\ttype");
        InstructionIterator it = listing.getInstructions(true);
        Function cur = null;
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction ins = it.next();
            Address a = ins.getAddress();
            Function f = fm.getFunctionContaining(a);
            if (f != null && f.getEntryPoint().equals(a)) {
                asm.println();
                asm.println("; ======== " + f.getName() + " ========");
            }
            String lbl = "";
            Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(a);
            if (s != null && (f == null || !f.getEntryPoint().equals(a))) lbl = s.getName() + ":";
            if (!lbl.isEmpty()) asm.println(lbl);
            asm.println("  " + a + "  " + ins.toString());
            for (Reference r : rm.getReferencesFrom(a)) {
                refs.println(a + "\t" + (f == null ? "-" : f.getName()) + "\t" + r.getToAddress() + "\t" + r.getReferenceType());
            }
        }
        asm.close();
        refs.close();
        println("listing exported");
    }
}
