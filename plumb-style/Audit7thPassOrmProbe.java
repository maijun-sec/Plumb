import java.nio.file.Path;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.AstDispatcher;
import io.github.maijunsec.plumb.style.StyleContext;
import io.github.maijunsec.plumb.style.quality.OrmLostUpdateCheck;
import java.util.List;

public class Audit7thPassOrmProbe {
  public static void main(String[] args) {
    String src = args.length > 0 ? args[0] : "";
    ParsedSource ps = new JavaSourceParser().parseFromString(Path.of("N.java"), src);
    StyleContext ctx = new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
    new AstDispatcher().register(new OrmLostUpdateCheck()).run(ctx);
    List<Finding> findings = ctx.findings();
    System.out.println("findings=" + findings.size());
    for (Finding f : findings) {
      System.out.println("  ruleId=" + f.ruleId() + " line=" + f.line() + " msg=" + f.message());
    }
  }
}
