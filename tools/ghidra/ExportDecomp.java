// Export decompiled C for every function, plus a function index.
// Usage (headless postScript): ExportDecomp.java <outdir>
// Imports (thunks in uninitialized blocks, e.g. NE "EXTERNAL") are listed, not decompiled.
// The index has a status column: ok, partial (decompiler hit bad instruction data), import, failed.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import java.io.*;

public class ExportDecomp extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = args.length > 0 ? args[0] : "/tmp";
        new File(outDir).mkdirs();
        String base = currentProgram.getName();
        DecompInterface di = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        di.setOptions(opts);
        di.toggleCCode(true);
        di.toggleSyntaxTree(false);
        di.setSimplificationStyle("decompile");
        di.openProgram(currentProgram);

        PrintWriter c = new PrintWriter(new FileWriter(new File(outDir, base + ".c")));
        PrintWriter idx = new PrintWriter(new FileWriter(new File(outDir, base + ".functions.tsv")));
        idx.println("entry\tname\tsize\tcallers\tcallees\tstatus");
        FunctionManager fm = currentProgram.getFunctionManager();
        int n = 0, ok = 0, partial = 0, imports = 0, failed = 0;
        for (Function f : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;
            int callers = f.getCallingFunctions(monitor).size();
            int callees = f.getCalledFunctions(monitor).size();
            MemoryBlock blk = currentProgram.getMemory().getBlock(f.getEntryPoint());
            String status;
            c.println("// ==== " + f.getName() + " @ " + f.getEntryPoint() + " (callers " + callers + ")");
            if (f.isExternal() || blk == null || !blk.isInitialized()) {
                status = "import";
                imports++;
                c.println("// import " + f.getParentNamespace().getName() + "." + f.getName());
                c.println();
            } else {
                DecompileResults r = di.decompileFunction(f, 300, monitor);
                if (r != null && r.decompileCompleted()) {
                    String code = r.getDecompiledFunction().getC();
                    if (code.contains("halt_baddata")) { status = "partial"; partial++; }
                    else { status = "ok"; ok++; }
                    c.println(code);
                } else {
                    status = "failed";
                    failed++;
                    String err = r == null ? "null" : r.getErrorMessage().replaceAll("\\s+", " ").trim();
                    c.println("// decompilation failed: " + err);
                    println("decompilation failed: " + f.getEntryPoint() + " " + f.getName() + ": " + err);
                }
            }
            idx.println(f.getEntryPoint() + "\t" + f.getName() + "\t" + f.getBody().getNumAddresses()
                    + "\t" + callers + "\t" + callees + "\t" + status);
            n++;
        }
        c.close();
        idx.close();
        di.dispose();
        println("Exported " + n + " functions to " + outDir + ": ok " + ok + ", partial " + partial
                + ", import " + imports + ", failed " + failed);
    }
}
