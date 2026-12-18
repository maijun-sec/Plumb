using System.Globalization;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;

namespace Plumb.CSharpSidecar;

/// <summary>
/// Holds the project compilation and translates files out of it.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why the compilation is project-scoped.</b> A per-file
/// <c>CSharpCompilation</c> cannot resolve a reference to a type declared in
/// another file of the same project. That is not a precision loss -- the
/// symbol would simply fail to bind, and the frontend would report "no
/// findings" for a project that contains a vulnerability. So the compilation
/// covers the whole project, and it is built ONCE and reused for every file.
/// </para>
/// <para>
/// <b>Why the session is long-lived.</b> Building the compilation is the
/// expensive part: it parses every source file and binds every reference.
/// Doing it once per project is what makes the sidecar approach viable at
/// all.
/// </para>
/// </remarks>
internal sealed class ProjectSession
{
    private readonly string _projectId;
    private readonly CSharpCompilation _compilation;
    private readonly Dictionary<string, SyntaxTree> _treesByPath = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The parse options the project was compiled with.
    /// </summary>
    /// <remarks>
    /// They are kept so that a file can be re-parsed under a DIFFERENT
    /// conditional-compilation configuration without changing anything else
    /// about it: the language version and the documentation mode have to stay
    /// the same, or the re-parsed tree is not the project's tree any more.
    /// </remarks>
    private readonly CSharpParseOptions _parseOptions;

    /// <summary>
    /// The preprocessor symbols the project was compiled with.
    /// </summary>
    /// <remarks>
    /// They are the symbols the BUILD decided. When they are unknown -- a scan
    /// of a source tree with no build capture -- they are empty, and a file
    /// whose code sits behind a conditional region then contributes nothing at
    /// all. See <see cref="TranslateUnderAssumedConfiguration"/>.
    /// </remarks>
    private readonly IReadOnlyCollection<string> _symbols;

    /// <summary>
    /// The counter that names the closures of the project.
    /// </summary>
    /// <remarks>
    /// It is shared by every member of the project, because the name has to be
    /// unique across the project: the TAC matches a call to a callee by the
    /// bare key -- the name and the arity, with the owner dropped -- and two
    /// closures with the same name would share it.
    /// </remarks>
    private readonly ClosureCounter _closureCounter = new();

    private ProjectSession(
        string projectId,
        CSharpCompilation compilation,
        CSharpParseOptions parseOptions,
        IReadOnlyCollection<string> symbols)
    {
        _projectId = projectId;
        _compilation = compilation;
        _parseOptions = parseOptions;
        _symbols = symbols;
    }

    /// <summary>The project id this session serves.</summary>
    public string ProjectId => _projectId;

    /// <summary>
    /// Build a project session.
    /// </summary>
    /// <param name="request">the openProject request</param>
    /// <returns>the session</returns>
    public static ProjectSession Open(Request request)
    {
        var trees = new List<SyntaxTree>();
        var treesByPath = new Dictionary<string, SyntaxTree>(StringComparer.OrdinalIgnoreCase);

        // The parse options are built ONCE and shared by every file: the
        // language version and the documentation mode have to be the same for
        // every tree of a compilation, and the symbols are what decide which
        // parts of a file are compiled at all.
        var symbols = request.PreprocessorSymbols ?? new List<string>();
        var parseOptions = new CSharpParseOptions(
            languageVersion: ResolveLanguageVersion(request.LangVersion),
            documentationMode: DocumentationMode.None,
            preprocessorSymbols: symbols);

        foreach (var source in request.Sources ?? new List<SourceFile>())
        {
            var text = SourceText.From(source.Text, System.Text.Encoding.UTF8);
            var tree = CSharpSyntaxTree.ParseText(text, parseOptions, path: source.Path);
            trees.Add(tree);
            treesByPath[source.Path] = tree;
        }

        var metadataReferences = new List<MetadataReference>();
        foreach (var reference in request.References ?? new List<string>())
        {
            if (string.IsNullOrWhiteSpace(reference))
            {
                continue;
            }
            try
            {
                metadataReferences.Add(MetadataReference.CreateFromFile(reference));
            }
            catch (Exception ex)
            {
                // A reference that cannot be loaded is a reference the compiler
                // will not see. The compile then reports the unresolved symbols,
                // which is the honest outcome. The failure is not fatal: the
                // rest of the references still work.
                Console.Error.WriteLine(
                    $"plumb-csharp-sidecar: could not load the reference '{reference}': {ex.Message}");
            }
        }

        // The reference assemblies of the running framework. Without them, even
        // `System.String` does not resolve, and the frontend's output would be
        // empty for a reason that has nothing to do with the code under
        // analysis.
        metadataReferences.AddRange(FrameworkReferences());

        // A file with TOP-LEVEL STATEMENTS is an executable: the compiler
        // synthesizes the entry point for it. Compiling such a source as a
        // library would report "must be an executable" -- a diagnostic about
        // the compilation's OUTPUT KIND, not about the code under analysis.
        // The output kind follows the source, so the diagnostics say what is
        // true about the CODE.
        var hasTopLevelStatements = trees.Any(tree =>
            (tree.GetRoot() as CompilationUnitSyntax)?.Members
                .OfType<GlobalStatementSyntax>()
                .Any() == true);

        var options = new CSharpCompilationOptions(
            hasTopLevelStatements
                ? OutputKind.ConsoleApplication
                : OutputKind.DynamicallyLinkedLibrary,
            nullableContextOptions: ResolveNullableOptions(request.NullableContextOptions),
            allowUnsafe: request.Unsafe,
            // The compilation is never emitted; it exists only to bind symbols.
            // Concurrent builds are disabled so that the diagnostic set is
            // deterministic.
            concurrentBuild: false,
            optimizationLevel: OptimizationLevel.Debug);

        var compilation = CSharpCompilation.Create(
            assemblyName: "Plumb.CSharpAnalysis",
            syntaxTrees: trees,
            references: metadataReferences,
            options: options);

        var session = new ProjectSession(request.ProjectId ?? "project", compilation, parseOptions, symbols);
        foreach (var pair in treesByPath)
        {
            session._treesByPath[pair.Key] = pair.Value;
        }
        return session;
    }

    /// <summary>
    /// The framework's own reference assemblies.
    /// </summary>
    /// <remarks>
    /// The trusted platform assemblies of the running runtime are one file per
    /// assembly, which is exactly the shape the compiler wants. The fallback is
    /// the shared framework directory.
    /// </remarks>
    /// <returns>the metadata references</returns>
    public static IEnumerable<MetadataReference> FrameworkReferences()
    {
        var trusted = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;
        if (!string.IsNullOrEmpty(trusted))
        {
            foreach (var path in trusted.Split(Path.PathSeparator))
            {
                if (path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                    && File.Exists(path))
                {
                    var reference = TryCreateReference(path);
                    if (reference is not null)
                    {
                        yield return reference;
                    }
                }
            }
            yield break;
        }

        // The fallback: the shared framework directory.
        var runtimeDirectory = Path.GetDirectoryName(typeof(object).Assembly.Location);
        if (runtimeDirectory is null || !Directory.Exists(runtimeDirectory))
        {
            yield break;
        }
        foreach (var path in Directory.EnumerateFiles(runtimeDirectory, "*.dll"))
        {
            var reference = TryCreateReference(path);
            if (reference is not null)
            {
                yield return reference;
            }
        }
    }

    private static MetadataReference? TryCreateReference(string path)
    {
        try
        {
            return MetadataReference.CreateFromFile(path);
        }
        catch (Exception)
        {
            // Not a managed assembly, or not loadable. It is skipped: the
            // compiler reports what it cannot resolve, which is the honest
            // outcome.
            return null;
        }
    }

    private static LanguageVersion ResolveLanguageVersion(string? requested)
    {
        if (string.IsNullOrWhiteSpace(requested))
        {
            return LanguageVersion.Latest;
        }
        if (requested.Equals("latest", StringComparison.OrdinalIgnoreCase))
        {
            return LanguageVersion.Latest;
        }
        if (requested.Equals("default", StringComparison.OrdinalIgnoreCase))
        {
            return LanguageVersion.Default;
        }
        if (Enum.TryParse<LanguageVersion>(requested, ignoreCase: true, out var parsed)
            && !LooksNumeric(requested))
        {
            return parsed;
        }
        // A build writes the version as a NUMBER ("12.0"), not as the compiler's
        // own spelling ("CSharp12"), so the number is what a captured request
        // normally carries.
        //
        // It is mapped here rather than left to Enum.TryParse, because the enum's
        // members are NAMED and SCALED: CSharp10 is the number 1000, not 10.
        // So Enum.TryParse("10") does not fail -- it succeeds and produces the
        // number 10, which is not a member at all. An undefined value makes the
        // compiler run at the newest language version, so the symptom is silent:
        // code the project itself would reject is compiled anyway, and nothing
        // reports the difference.
        var numeric = NumericLanguageVersion(requested);
        if (numeric.HasValue)
        {
            return numeric.Value;
        }
        return LanguageVersion.Latest;
    }

    /// <summary>
    /// Whether a spelling is a number rather than a name.
    /// </summary>
    /// <param name="requested">the requested version</param>
    /// <returns>true when the spelling starts with a digit</returns>
    private static bool LooksNumeric(string requested)
    {
        var text = requested.Trim();
        return text.Length > 0 && char.IsDigit(text[0]);
    }

    /// <summary>
    /// The language version for a numeric spelling.
    /// </summary>
    /// <remarks>
    /// The accepted spellings are "12", "12.0" and "12.0.1" -- the shapes a build
    /// file writes the version in. Only the leading component is read, because
    /// the language version is the major version; the rest is the framework and
    /// the patch level. The one exception is 7.1, 7.2 and 7.3, which are
    /// separate language versions.
    /// </remarks>
    /// <param name="requested">the requested version</param>
    /// <returns>the version, or null when the spelling names no version</returns>
    private static LanguageVersion? NumericLanguageVersion(string requested)
    {
        var text = requested.Trim();
        var dot = text.IndexOf('.');
        var majorText = dot < 0 ? text : text.Substring(0, dot);
        if (!int.TryParse(majorText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var major))
        {
            return null;
        }
        if (dot < 0)
        {
            return major switch
            {
                1 => LanguageVersion.CSharp1,
                2 => LanguageVersion.CSharp2,
                3 => LanguageVersion.CSharp3,
                4 => LanguageVersion.CSharp4,
                5 => LanguageVersion.CSharp5,
                6 => LanguageVersion.CSharp6,
                7 => LanguageVersion.CSharp7,
                8 => LanguageVersion.CSharp8,
                9 => LanguageVersion.CSharp9,
                10 => LanguageVersion.CSharp10,
                11 => LanguageVersion.CSharp11,
                12 => LanguageVersion.CSharp12,
                _ => null,
            };
        }
        var minorText = text.Substring(dot + 1);
        var end = minorText.IndexOf('.');
        if (end >= 0)
        {
            minorText = minorText.Substring(0, end);
        }
        if (!int.TryParse(minorText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var minor))
        {
            return null;
        }
        if (major != 7)
        {
            return null;
        }
        return minor switch
        {
            1 => LanguageVersion.CSharp7_1,
            2 => LanguageVersion.CSharp7_2,
            3 => LanguageVersion.CSharp7_3,
            _ => null,
        };
    }

    private static NullableContextOptions ResolveNullableOptions(string? requested)
    {
        if (string.IsNullOrWhiteSpace(requested))
        {
            return NullableContextOptions.Disable;
        }
        return requested.ToLowerInvariant() switch
        {
            "enable" => NullableContextOptions.Enable,
            "warnings" => NullableContextOptions.Warnings,
            "annotations" => NullableContextOptions.Annotations,
            _ => NullableContextOptions.Disable,
        };
    }

    /// <summary>
    /// The compiler's diagnostics for the whole project.
    /// </summary>
    /// <returns>the diagnostics</returns>
    public List<Diagnostic> Diagnostics()
    {
        var result = new List<Diagnostic>();
        foreach (var diagnostic in _compilation.GetDiagnostics())
        {
            var lineSpan = diagnostic.Location.GetLineSpan();
            result.Add(new Diagnostic
            {
                Severity = diagnostic.Severity.ToString().ToLowerInvariant(),
                Message = diagnostic.GetMessage(),
                Path = diagnostic.Location.IsInSource ? diagnostic.Location.SourceTree?.FilePath : null,
                Line = lineSpan.StartLinePosition.Line + 1,
                Column = lineSpan.StartLinePosition.Character + 1,
            });
        }
        return result;
    }

    /// <summary>
    /// Translate one file of the project.
    /// </summary>
    /// <param name="path">the file's path</param>
    /// <returns>the functions declared in the file</returns>
    /// <remarks>
    /// <para>
    /// <b>Why a file that contributes nothing is analysed again.</b> A file
    /// whose whole body sits behind a conditional-compilation region yields
    /// NO function when the build's symbols do not define that region's
    /// symbol -- and a scan of a source tree has no build capture, so the
    /// symbols are unknown and the region is not compiled. The file then
    /// contributes nothing to the analysis, and the scan reports it as "not
    /// analysed": the whole file is invisible, and a vulnerability in it is
    /// invisible with it.
    /// </para>
    /// <para>
    /// So a file that contributes NOTHING is analysed a second time, under
    /// the conditional-compilation configuration its own directives name. The
    /// second analysis is an ASSUMPTION, and it is recorded as one -- see
    /// <see cref="TranslateUnderAssumedConfiguration"/>. A file that
    /// contributes something is NOT re-analysed: the project's own
    /// configuration is the truth for it, and a second analysis would only
    /// mix two configurations into one TAC.
    /// </para>
    /// </remarks>
    public List<Function> Translate(string path)
    {
        var functions = new List<Function>();

        if (!_treesByPath.TryGetValue(path, out var tree))
        {
            // The file is not part of the open project. The Java side asked for
            // something the sidecar does not have; saying so is better than
            // returning an empty result that reads like "no findings".
            functions.Add(new Function
            {
                Name = "<unknown>",
                Signature = "<unknown>",
                Problems =
                {
                    new Problem
                    {
                        Kind = "PARSE_PROBLEM",
                        Message = $"the file '{path}' is not part of the open project",
                    },
                },
            });
            return functions;
        }

        var model = _compilation.GetSemanticModel(tree);
        var translated = TranslateTree(tree, model);
        if (translated.Count > 0)
        {
            return translated;
        }

        return TranslateUnderAssumedConfiguration(tree);
    }

    /// <summary>
    /// The functions one file declares, under the compilation it belongs to.
    /// </summary>
    /// <param name="tree">the file's syntax tree</param>
    /// <param name="model">the semantic model of that tree</param>
    /// <returns>the functions the file declares</returns>
    private List<Function> TranslateTree(SyntaxTree tree, SemanticModel model)
    {
        var functions = new List<Function>();
        var root = tree.GetRoot();

        // The TOP-LEVEL STATEMENTS of the file. They are the body of the
        // entry point the compiler synthesizes for them, and they are the
        // WHOLE of a modern console application's logic -- so a file that
        // has nothing else would otherwise contribute nothing to the
        // analysis.
        var topLevel = (root as CompilationUnitSyntax)?.Members
            .OfType<GlobalStatementSyntax>()
            .ToList() ?? new List<GlobalStatementSyntax>();
        if (topLevel.Count > 0)
        {
            functions.AddRange(TranslateTopLevel(topLevel, model));
        }

        foreach (var declaration in root.DescendantNodes())
        {
            switch (declaration)
            {
                case MethodDeclarationSyntax method:
                    functions.AddRange(TranslateMethod(method, model));
                    break;

                case ConstructorDeclarationSyntax constructor:
                    functions.AddRange(TranslateConstructor(constructor, model));
                    break;

                case PropertyDeclarationSyntax property:
                    // A property's ACCESSORS are the functions. The property
                    // itself is not a function: it has no body and no call
                    // target of its own.
                    foreach (var accessor in property.AccessorList?.Accessors ?? default)
                    {
                        functions.AddRange(TranslateAccessor(accessor, model, property));
                    }
                    if (property.ExpressionBody is not null)
                    {
                        functions.AddRange(TranslateExpressionBodyProperty(property, model));
                    }
                    break;

                case LocalFunctionStatementSyntax localFunction:
                    functions.AddRange(TranslateLocalFunction(localFunction, model));
                    break;
            }
        }

        return functions;
    }

    /// <summary>
    /// The functions a file declares under an ASSUMED conditional-compilation
    /// configuration.
    /// </summary>
    /// <param name="tree">the file's syntax tree</param>
    /// <returns>the functions, or none when the assumption yields none</returns>
    /// <remarks>
    /// <para>
    /// <b>WHY THE ASSUMPTION EXISTS.</b> The conditional-compilation symbols
    /// are a fact about the BUILD, and a scan of a source tree has no build
    /// capture. With no symbols, a region guarded by a symbol the project
    /// defines is not compiled at all, and the compiler reports NO error --
    /// an inactive region is not a mistake. The file is therefore analysed as
    /// if it were empty, and the analysis of a file with a vulnerability in it
    /// is empty too.
    /// </para>
    /// <para>
    /// <b>WHY THE ASSUMPTION IS THE FILE'S OWN SYMBOLS.</b> The file names
    /// the symbol it is guarded by, and the project's symbol set is unknown,
    /// so the file's own name is the only evidence there is about which
    /// configuration it ships. Defining it makes the guarded region part of
    /// the compilation, which is what turns the file from an empty file into
    /// a file with functions.
    /// </para>
    /// <para>
    /// <b>WHY THE ASSUMPTION IS RECORDED.</b> The analysis does not know
    /// whether the project compiles that region, so it does not know what the
    /// code it analysed DOES. That is a loss of meaning, so every function
    /// carries a drop saying so, and the precision follows from the drop.
    /// </para>
    /// </remarks>
    private List<Function> TranslateUnderAssumedConfiguration(SyntaxTree tree)
    {
        var assumed = new HashSet<string>(_symbols, StringComparer.Ordinal);
        assumed.UnionWith(SymbolsOf(tree));
        if (assumed.Count == _symbols.Count)
        {
            // The file names no symbol of its own, so there is no assumption
            // to make: it is empty because it has no code, and re-analysing it
            // would produce the same nothing.
            return new List<Function>();
        }

        var options = _parseOptions.WithPreprocessorSymbols(assumed);
        var assumedTree = CSharpSyntaxTree.ParseText(tree.GetText(), options, path: tree.FilePath);
        var compilation = _compilation.ReplaceSyntaxTree(tree, assumedTree);
        var functions = TranslateTree(assumedTree, compilation.GetSemanticModel(assumedTree));
        if (functions.Count == 0)
        {
            return functions;
        }

        foreach (var function in functions)
        {
            function.Drops ??= new List<Drop>();
            function.Drops.Add(AssumedConfigurationDrop());
            // The assumption costs the analysis its certainty about what the
            // code does, which is the strongest loss there is: a degraded
            // function may not be reasoned about at all.
            function.Precision = "SOURCE_DEGRADED";
        }

        return functions;
    }

    /// <summary>
    /// The symbols the file's own conditional-compilation directives name.
    /// </summary>
    /// <param name="tree">the file's syntax tree</param>
    /// <returns>the symbols the file's regions are guarded by</returns>
    /// <remarks>
    /// Only the symbols that have to be TRUE for a region to be compiled are
    /// collected. A negated one has to be FALSE, and defining it would take
    /// the region OUT of the compilation -- which is the opposite of what is
    /// wanted here.
    /// </remarks>
    private static IReadOnlyCollection<string> SymbolsOf(SyntaxTree tree)
    {
        var symbols = new HashSet<string>(StringComparer.Ordinal);
        foreach (var trivia in tree.GetRoot().DescendantTrivia())
        {
            switch (trivia.GetStructure())
            {
                case IfDirectiveTriviaSyntax ifDirective:
                    CollectConditionSymbols(ifDirective.Condition, negated: false, symbols);
                    break;
                case ElifDirectiveTriviaSyntax elifDirective:
                    CollectConditionSymbols(elifDirective.Condition, negated: false, symbols);
                    break;
            }
        }
        return symbols;
    }

    /// <summary>
    /// The symbols a conditional-compilation condition names.
    /// </summary>
    /// <param name="condition">the condition</param>
    /// <param name="negated">whether the condition is under a negation</param>
    /// <param name="into">the set the symbols are collected into</param>
    private static void CollectConditionSymbols(
        ExpressionSyntax condition,
        bool negated,
        HashSet<string> into)
    {
        switch (condition)
        {
            case PrefixUnaryExpressionSyntax unary when unary.IsKind(SyntaxKind.LogicalNotExpression):
                CollectConditionSymbols(unary.Operand, !negated, into);
                return;
            case ParenthesizedExpressionSyntax parenthesized:
                CollectConditionSymbols(parenthesized.Expression, negated, into);
                return;
            case BinaryExpressionSyntax binary:
                CollectConditionSymbols(binary.Left, negated, into);
                CollectConditionSymbols(binary.Right, negated, into);
                return;
            case IdentifierNameSyntax identifier:
                if (!negated)
                {
                    into.Add(identifier.Identifier.ValueText);
                }
                return;
            default:
                // A condition that is not a symbol -- a comparison, a call --
                // names nothing that could be defined.
                return;
        }
    }

    /// <summary>
    /// The drop that records the assumed conditional-compilation configuration.
    /// </summary>
    /// <returns>the drop</returns>
    private static Drop AssumedConfigurationDrop()
    {
        return new Drop
        {
            Construct = AssumedConfigurationConstruct,
            Detail =
                "the file was analysed under the conditional-compilation configuration its own "
                + "directives name, because the project's symbols are unknown: the analysis does "
                + "not know whether the project compiles this code",
            Impact = DropImpact.Semantics,
            Scope = DropScope.Function,
            Line = -1,
            Column = -1,
        };
    }

    /// <summary>
    /// The construct id of the assumed-configuration drop.
    /// </summary>
    /// <remarks>
    /// It belongs to the drop vocabulary that <c>DropIds</c> holds, so it is
    /// read from there rather than spelled out again here.
    /// </remarks>
    private const string AssumedConfigurationConstruct = DropIds.AssumedConfiguration;

    /// <summary>
    /// Lower the top-level statements of a file.
    /// </summary>
    /// <param name="statements">the statements</param>
    /// <param name="model">the semantic model</param>
    /// <returns>the function</returns>
    /// <remarks>
    /// <para>
    /// The compiler wraps top-level statements in a synthesized entry point
    /// named {@code <Main>$}, on a synthesized class named {@code Program}.
    /// The symbol is read from the compilation, so the function carries the
    /// entry point's own signature -- including the parameters the file
    /// declares, such as {@code string[] args}.
    /// </para>
    /// <para>
    /// When the symbol cannot be found the function is still emitted: the
    /// statements are the code, and dropping them would drop the file.
    /// </para>
    /// </remarks>
    private List<Function> TranslateTopLevel(List<GlobalStatementSyntax> statements, SemanticModel model)
    {
        var entry = TopLevelEntryPoint();
        var translator = new TacTranslator(model, _closureCounter);
        translator.TranslateTopLevel(statements, entry);
        return WithClosures(
            BuildFunction(
                entry,
                name: "<Main>$",
                enclosingClass: entry?.ContainingType is null ? "Program" : TypeMapper.FullName(entry.ContainingType),
                translator),
            translator);
    }

    /// <summary>
    /// The synthesized entry point of a compilation that has top-level statements.
    /// </summary>
    /// <returns>the method symbol, or null when the compilation has none</returns>
    private IMethodSymbol? TopLevelEntryPoint()
    {
        var program = _compilation.GetTypeByMetadataName("Program");
        if (program is null)
        {
            return null;
        }
        foreach (var member in program.GetMembers())
        {
            if (member is IMethodSymbol method && method.Name == "<Main>$")
            {
                return method;
            }
        }
        return null;
    }

    private List<Function> TranslateMethod(MethodDeclarationSyntax method, SemanticModel model)
    {
        var symbol = model.GetDeclaredSymbol(method) as IMethodSymbol;
        var translator = new TacTranslator(model, _closureCounter);
        translator.Translate(method, symbol);
        if (method.ExpressionBody is not null)
        {
            translator.TranslateArrow(method.ExpressionBody, symbol);
        }

        return WithClosures(
            BuildFunction(
                symbol,
                name: method.Identifier.ValueText,
                enclosingClass: symbol?.ContainingType is null ? null : TypeMapper.FullName(symbol.ContainingType),
                translator),
            translator);
    }

    private List<Function> TranslateConstructor(ConstructorDeclarationSyntax constructor, SemanticModel model)
    {
        var symbol = model.GetDeclaredSymbol(constructor) as IMethodSymbol;
        var translator = new TacTranslator(model, _closureCounter);
        translator.Translate(constructor, symbol);
        if (constructor.ExpressionBody is not null)
        {
            translator.TranslateArrow(constructor.ExpressionBody, symbol);
        }

        return WithClosures(
            BuildFunction(
                symbol,
                name: symbol is null ? constructor.Identifier.ValueText : Signature.MethodName(symbol),
                enclosingClass: symbol?.ContainingType is null ? constructor.Identifier.ValueText : TypeMapper.FullName(symbol.ContainingType),
                translator,
                memberKind: constructor.Modifiers.Any(m => m.IsKind(SyntaxKind.StaticKeyword))
                    ? MemberKinds.StaticInitializer
                    : MemberKinds.Constructor),
            translator);
    }

    private List<Function> TranslateAccessor(
        AccessorDeclarationSyntax accessor,
        SemanticModel model,
        PropertyDeclarationSyntax property)
    {
        var symbol = model.GetDeclaredSymbol(accessor) as IMethodSymbol;
        var translator = new TacTranslator(model, _closureCounter);
        translator.Translate(accessor, symbol);
        if (accessor.ExpressionBody is not null)
        {
            translator.TranslateArrow(accessor.ExpressionBody, symbol);
        }

        return WithClosures(
            BuildFunction(
                symbol,
                name: $"{property.Identifier.ValueText}.{accessor.Keyword.ValueText}",
                enclosingClass: symbol?.ContainingType is null ? property.Identifier.ValueText : TypeMapper.FullName(symbol.ContainingType),
                translator,
                memberKind: MemberKinds.Getter),
            translator);
    }

    private List<Function> TranslateExpressionBodyProperty(
        PropertyDeclarationSyntax property,
        SemanticModel model)
    {
        var symbol = model.GetDeclaredSymbol(property) as IPropertySymbol;
        var getter = symbol?.GetMethod;
        var translator = new TacTranslator(model, _closureCounter);

        // An expression-bodied property is a getter whose body is the
        // expression. It is lowered as a function so that a taint flowing into
        // the property's value is visible.
        if (property.ExpressionBody is not null)
        {
            translator.TranslateArrow(property.ExpressionBody, getter);
        }

        return WithClosures(
            BuildFunction(
                getter,
                name: $"{property.Identifier.ValueText}.get",
                enclosingClass: symbol?.ContainingType is null ? null : TypeMapper.FullName(symbol.ContainingType),
                translator,
                memberKind: MemberKinds.Getter),
            translator);
    }

    private List<Function> TranslateLocalFunction(
        LocalFunctionStatementSyntax localFunction,
        SemanticModel model)
    {
        var symbol = model.GetDeclaredSymbol(localFunction) as IMethodSymbol;
        var translator = new TacTranslator(model, _closureCounter);
        translator.Translate(localFunction, symbol);
        if (localFunction.ExpressionBody is not null)
        {
            translator.TranslateArrow(localFunction.ExpressionBody, symbol);
        }

        return WithClosures(
            BuildFunction(
                symbol,
                name: localFunction.Identifier.ValueText,
                enclosingClass: symbol?.ContainingType is null ? null : TypeMapper.FullName(symbol.ContainingType),
                translator,
                memberKind: MemberKinds.LocalFunction),
            translator);
    }

    /// <summary>
    /// A member's function, followed by the functions its closures produced.
    /// </summary>
    /// <param name="function">the member's own function</param>
    /// <param name="translator">the translator that lowered the member</param>
    /// <returns>the member's function and its closures</returns>
    /// <remarks>
    /// A closure is a function of its own, and it has to reach the store like
    /// any other, or the body it holds would be invisible to the analysis:
    /// the finding inside a handler that the program registers would be
    /// absent, and the scan would report success.
    /// </remarks>
    private static List<Function> WithClosures(Function function, TacTranslator translator)
    {
        var functions = new List<Function> { function };
        functions.AddRange(translator.ClosureFunctions);
        return functions;
    }

    private static Function BuildFunction(
        IMethodSymbol? symbol,
        string name,
        string? enclosingClass,
        TacTranslator translator,
        string? memberKind = null)
    {
        var returnType = TypeMapper.Map(symbol?.ReturnType);
        var precision = translator.PrecisionFromDrops();
        if (translator.Degraded && precision == "SOURCE_FULL")
        {
            // A function that carries a loss is never fully understood, even
            // if the loss was recorded by a path that does not go through a
            // drop.
            precision = "SOURCE_LOWERED";
        }

        var annotations = AnnotationsOf(symbol);

        return new Function
        {
            Name = name,
            Signature = symbol is null ? name : Signature.Declaration(symbol),
            EnclosingClass = enclosingClass,
            ReturnType = returnType,
            Precision = precision,
            MemberKind = memberKind ?? translator.MemberKind,
            Synthetic = symbol?.IsImplicitlyDeclared ?? false,
            Params = translator.Params.ToList(),
            Parameters = translator.Params.ToList(),
            Locals = translator.Locals.ToList(),
            ScopeBindings = translator.ScopeBindings.ToList(),
            Instructions = translator.Instructions.ToList(),
            Problems = translator.Problems.ToList(),
            Drops = translator.Drops.ToList(),
            TryRegions = translator.TryRegions.ToList(),
            Domain = TypeMapper.Domain(returnType),
            MethodAnnotations = annotations.Names.Count > 0 ? annotations.Names : null,
            ClassAnnotations = annotations.ClassNames.Count > 0 ? annotations.ClassNames : null,
            AnnotationValues = annotations.Values.Count > 0 ? annotations.Values : null,
        };
    }

    /// <summary>
    /// The attributes on a member and on its declaring type.
    /// </summary>
    /// <param name="symbol">the member's symbol</param>
    /// <returns>the names, the values, and the declaring type's names</returns>
    /// <remarks>
    /// <para>
    /// An attribute is a security fact: it marks an entry point, an
    /// authorization check, a validation, a data binding. The sidecar read
    /// NO attributes at all -- there was not a single attribute read anywhere
    /// in it -- so every one of those marks was invisible to the analysis.
    /// </para>
    /// <para>
    /// The argument values are in a TEXT form: <c>Name(arg1,arg2)</c>. The
    /// text form is deliberate: a structured table would need a grammar the
    /// engine would have to know, and a text form is something a report can
    /// print.
    /// </para>
    /// </remarks>
    private static (List<string> Names, List<string> ClassNames, Dictionary<string, string> Values)
        AnnotationsOf(ISymbol? symbol)
    {
        var names = new List<string>();
        var classNames = new List<string>();
        var values = new Dictionary<string, string>();

        foreach (var attribute in symbol?.GetAttributes() ?? Enumerable.Empty<AttributeData>())
        {
            var name = AttributeName(attribute);
            if (name == "")
            {
                continue;
            }
            names.Add(name);

            // The arguments. A POSITIONAL argument is the first argument of
            // the constructor; a NAMED argument is the one the source names.
            var arguments = new List<string>();
            foreach (var argument in attribute.ConstructorArguments)
            {
                arguments.Add(ArgumentText(argument));
            }
            foreach (var argument in attribute.NamedArguments)
            {
                arguments.Add(argument.Key + "=" + ArgumentText(argument.Value));
            }
            if (arguments.Count > 0)
            {
                values[name] = name + "(" + string.Join(",", arguments) + ")";
            }
        }

        foreach (var attribute in symbol?.ContainingType?.GetAttributes() ?? Enumerable.Empty<AttributeData>())
        {
            var name = AttributeName(attribute);
            if (name == "")
            {
                continue;
            }
            classNames.Add(name);

            var arguments = new List<string>();
            foreach (var argument in attribute.ConstructorArguments)
            {
                arguments.Add(ArgumentText(argument));
            }
            foreach (var argument in attribute.NamedArguments)
            {
                arguments.Add(argument.Key + "=" + ArgumentText(argument.Value));
            }
            if (arguments.Count > 0)
            {
                values[name] = name + "(" + string.Join(",", arguments) + ")";
            }
        }

        return (names, classNames, values);
    }

    /// <summary>
    /// The name of an attribute, as the source spells it.
    /// </summary>
    /// <param name="attribute">the attribute</param>
    /// <returns>the name, or an empty string when it cannot be resolved</returns>
    /// <remarks>
    /// The <c>Attribute</c> suffix is dropped, because that is how the source
    /// spells it: <c>[Obsolete]</c> names the class <c>ObsoleteAttribute</c>,
    /// and a report that says "ObsoleteAttribute" is a report about a class
    /// name rather than about the program.
    /// </remarks>
    private static string AttributeName(AttributeData attribute)
    {
        var name = attribute.AttributeClass?.Name ?? "";
        const string suffix = "Attribute";
        if (name.Length > suffix.Length && name.EndsWith(suffix, StringComparison.Ordinal))
        {
            return name.Substring(0, name.Length - suffix.Length);
        }
        return name;
    }

    /// <summary>
    /// The text form of one attribute argument.
    /// </summary>
    /// <param name="argument">the argument</param>
    /// <returns>the argument's text</returns>
    /// <remarks>
    /// <para>
    /// The argument's VALUE, not its type: a <c>TypedConstant</c> prints as
    /// the name of the type that holds it, so reading the text of the
    /// constant itself would give "Microsoft.CodeAnalysis.TypedConstant"
    /// where the program wrote <c>"legacy"</c>.
    /// </para>
    /// <para>
    /// An argument whose value the COMPILER computed -- a type, an enum
    /// member -- has no source text of its own, so its value is used
    /// instead. The fact is not lost either way.
    /// </para>
    /// </remarks>
    private static string ArgumentText(TypedConstant argument)
    {
        switch (argument.Kind)
        {
            case TypedConstantKind.Array:
            {
                var elements = argument.Values.Select(ArgumentText);
                return "[" + string.Join(",", elements) + "]";
            }
            case TypedConstantKind.Type:
                return argument.Type?.Name ?? "";
            case TypedConstantKind.Enum:
                return argument.Type?.Name + "." + argument.Value;
            default:
                return argument.Value?.ToString() ?? "";
        }
    }
}
