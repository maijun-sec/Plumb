using System.Collections.Generic;
using System.Runtime.CompilerServices;
using Microsoft.CodeAnalysis;

namespace Plumb.CSharpSidecar;

/// <summary>
/// The names the compilation's referenced assemblies give to the types they forward.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why a type can be missing and still be nameable.</b> A reference
/// assembly can carry a TYPE FORWARD: it says "the type
/// <c>System.Data.SqlClient.SqlCommand</c> lives in another assembly". When
/// that other assembly is not referenced -- which is the ordinary state of
/// affairs for a project whose packages are not installed -- the compiler
/// cannot bind the type, and the symbol it hands back is an error type that
/// carries the SIMPLE name only.
/// </para>
/// <para>
/// The forwarding table answers "where does this type live", and it is read
/// from the assemblies that ARE referenced.  So a type the compiler could
/// not bind is still named by the archive that carries it: the owner becomes
/// <c>System.Data.SqlClient.SqlCommand</c> instead of <c>SqlCommand</c>, and
/// the sink catalogue -- which names sinks by their full name -- can reach
/// the call.
/// </para>
/// <para>
/// Without this, every call into an absent package was invisible to the
/// catalogue: the owner had no namespace, and no pattern that names a
/// namespace could match it.
/// </para>
/// </remarks>
internal sealed class ForwardedTypes
{
    /// <summary>
    /// One table per compilation.  A translator is created per METHOD, and the
    /// table is read from the referenced assemblies, so it must not be built
    /// again for every one of them.
    /// </summary>
    private static readonly ConditionalWeakTable<Compilation, ForwardedTypes> Tables = new();

    /// <summary>The full name of each forwarded type, by its simple name.</summary>
    private readonly Dictionary<string, string> _bySimpleName = new();

    /// <summary>
    /// The forwarding table of a compilation.
    /// </summary>
    /// <param name="compilation">the compilation</param>
    /// <returns>the table</returns>
    public static ForwardedTypes For(Compilation compilation)
    {
        return Tables.GetValue(compilation, From);
    }

    /// <summary>
    /// Read the forwarding tables of the compilation's referenced assemblies.
    /// </summary>
    /// <param name="compilation">the compilation</param>
    /// <returns>the table</returns>
    private static ForwardedTypes From(Compilation compilation)
    {
        var table = new ForwardedTypes();
        foreach (IAssemblySymbol assembly in compilation.SourceModule.ReferencedAssemblySymbols)
        {
            foreach (INamedTypeSymbol forwarded in assembly.GetForwardedTypes())
            {
                string? full = FullName(forwarded);
                if (full is null)
                {
                    continue;
                }
                string simple = SimpleName(forwarded);
                // Two assemblies may forward the same simple name.  The
                // smaller full name wins, so the table does not depend on the
                // order the references happen to be listed in.
                if (!table._bySimpleName.TryGetValue(simple, out string? existing)
                    || string.CompareOrdinal(full, existing) < 0)
                {
                    table._bySimpleName[simple] = full;
                }
            }
        }
        return table;
    }

    /// <summary>
    /// The full name of a type the compiler could not bind, or null when no
    /// referenced assembly forwards a type of that name.
    /// </summary>
    /// <param name="type">the type</param>
    /// <returns>the full name, or null</returns>
    public string? NameOf(ITypeSymbol? type)
    {
        if (type is not INamedTypeSymbol named)
        {
            return null;
        }
        if (named.TypeKind != TypeKind.Error)
        {
            return null;
        }
        return _bySimpleName.TryGetValue(SimpleName(named), out string? full) ? full : null;
    }

    /// <summary>The simple name of a type, without its generic arity.</summary>
    /// <param name="named">the type</param>
    /// <returns>the simple name</returns>
    private static string SimpleName(INamedTypeSymbol named)
    {
        string name = named.Name;
        int tick = name.IndexOf('`');
        return tick >= 0 ? name.Substring(0, tick) : name;
    }

    /// <summary>The full name of a type, in .NET's own namespace form.</summary>
    /// <param name="named">the type</param>
    /// <returns>the full name, or null when it has none</returns>
    private static string? FullName(INamedTypeSymbol named)
    {
        string name = SimpleName(named);
        if (named.ContainingType is not null)
        {
            string? outer = FullName(named.ContainingType);
            return outer is null ? null : outer + "." + name;
        }
        string? ns = named.ContainingNamespace?.ToDisplayString();
        if (string.IsNullOrEmpty(ns) || ns == "<global namespace>")
        {
            return name;
        }
        return ns + "." + name;
    }
}
