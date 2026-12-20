// Naprawa dekompilacji jednej funkcji 16-bitowej (NE): argument = adres funkcji (np. 1010:508d).
// Kolejno: dekompilacja bez zmian; reset sygnatury do dynamicznego przydziału; wartości DS i ES
// z kontekstu najbliższej funkcji, która je ma, na całe ciało funkcji. Po każdej zmianie
// dekompiluje ponownie i wypisuje wynik; zostawia pierwszą zmianę, która pomogła.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.data.*;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.symbol.*;
import java.math.BigInteger;

public class FixOneDecomp extends GhidraScript {
    private DecompInterface di;

    private String tryDecomp(Function f) {
        DecompileResults r = di.decompileFunction(f, 120, monitor);
        if (r != null && r.decompileCompleted())
            return null;
        if (r == null)
            return "brak wyniku";
        return "[" + r.getErrorMessage().replaceAll("\\s+", " ").trim() + "] start " + !r.failedToStart()
            + ", limit " + r.isTimedOut() + ", anulowane " + r.isCancelled();
    }

    private BigInteger near(Register reg, Function self) {
        ProgramContext pc = currentProgram.getProgramContext();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        BigInteger best = null;
        long bestd = Long.MAX_VALUE;
        while (it.hasNext()) {
            Function g = it.next();
            if (g.equals(self))
                continue;
            BigInteger v = pc.getValue(reg, g.getEntryPoint(), false);
            if (v == null)
                continue;
            long d = Math.abs(g.getEntryPoint().getOffset() - self.getEntryPoint().getOffset());
            if (d < bestd) { bestd = d; best = v; }
        }
        return best;
    }

    @Override
    public void run() throws Exception {
        Address a = currentProgram.getAddressFactory().getAddress(getScriptArgs()[0]);
        Function f = getFunctionAt(a);
        di = new DecompInterface();
        di.setOptions(new DecompileOptions());
        di.toggleCCode(true);
        di.toggleSyntaxTree(false);
        di.setSimplificationStyle("decompile");
        di.openProgram(currentProgram);
        String e = tryDecomp(f);
        println("bez zmian: " + (e == null ? "OK" : e));
        if (e == null)
            return;
        f.setCustomVariableStorage(false);
        e = tryDecomp(f);
        println("dynamiczny przydział: " + (e == null ? "OK" : e));
        if (e == null)
            return;
        /* Wywołania pośrednie (np. CALLF [mem] do API VxD): sygnatura void(void) w miejscu
         * wywołania, żeby dekompilator nie zgadywał parametrów z rejestrów segmentowych. */
        InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
        while (ii.hasNext()) {
            Instruction in = ii.next();
            if (!in.getFlowType().isCall() || !in.getFlowType().isComputed())
                continue;
            FunctionDefinitionDataType sig = new FunctionDefinitionDataType("ind_" + in.getAddress().toString().replace(':', '_'));
            sig.setReturnType(VoidDataType.dataType);
            sig.setArguments(new ParameterDefinition[0]);
            HighFunctionDBUtil.writeOverride(f, in.getAddress(), sig);
            println("sygnatura void(void) dla wywołania pośredniego w " + in.getAddress() + ": " + in);
        }
        e = tryDecomp(f);
        println("po sygnaturach wywołań pośrednich: " + (e == null ? "OK" : e));
        if (e == null)
            return;
        ProgramContext pc = currentProgram.getProgramContext();
        for (String rn : new String[] { "DS", "ES" }) {
            Register reg = currentProgram.getRegister(rn);
            BigInteger v = near(reg, f);
            println(rn + " z sąsiedniej funkcji: " + (v == null ? "brak" : v.toString(16)));
            if (v == null)
                continue;
            AddressSetView body = f.getBody();
            for (AddressRange r : body)
                pc.setValue(reg, r.getMinAddress(), r.getMaxAddress(), v);
            e = tryDecomp(f);
            println("po ustawieniu " + rn + ": " + (e == null ? "OK" : e));
            if (e == null)
                return;
        }
    }
}
