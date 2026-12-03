// kql-validate: parse and semantically check every analytics rule and workbook
// query with Microsoft's Kusto.Language library, against the table schemas in
// schemas/tables.json.
//
// For each rule it fails on:
//   * any Kusto.Language diagnostic with Severity "Error" (syntax errors, unknown
//     tables, unknown columns, type mismatches, wrong function arguments);
//   * a query whose result is not tabular;
//   * an entity mapping, custom detail, alertSeverityColumnName or {{placeholder}}
//     in alertDisplayNameFormat that names a column the query does not output.
// Warnings are printed but do not fail the run.
//
// Usage:
//   dotnet run --project tools/kql-validate -- --repo . [--self-test]

using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Kusto.Language;
using Kusto.Language.Symbols;
using YamlDotNet.RepresentationModel;

internal static class Program
{
    private static readonly bool InGitHubActions =
        Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true";

    private static int Main(string[] args)
    {
        var repo = Path.GetFullPath(ArgValue(args, "--repo") ?? ".");
        var globals = LoadGlobals(Path.Combine(repo, "schemas", "tables.json"));

        if (args.Contains("--self-test"))
        {
            return SelfTest(globals);
        }

        var results = new List<(string File, string Name, int Errors, int Warnings, int Columns)>();
        var failed = 0;

        foreach (var path in Directory.EnumerateFiles(Path.Combine(repo, "detections"), "*.yaml", SearchOption.AllDirectories).OrderBy(p => p, StringComparer.Ordinal))
        {
            var rel = Path.GetRelativePath(repo, path).Replace('\\', '/');
            var (errors, warnings, columns, name) = ValidateRule(path, rel, globals);
            results.Add((rel, name, errors, warnings, columns));
            if (errors > 0) failed++;
        }

        var workbookDir = Path.Combine(repo, "workbooks");
        if (Directory.Exists(workbookDir))
        {
            foreach (var path in Directory.EnumerateFiles(workbookDir, "*.json").OrderBy(p => p, StringComparer.Ordinal))
            {
                var rel = Path.GetRelativePath(repo, path).Replace('\\', '/');
                foreach (var (id, query) in WorkbookQueries(path))
                {
                    var (errors, warnings, columns) = ValidateQuery(query, rel, 0, globals, null);
                    results.Add((rel, $"workbook item {id}", errors, warnings, columns));
                    Console.WriteLine($"{(errors == 0 ? "PASS" : "FAIL")} {rel} item '{id}' ({columns} output columns, {warnings} warnings)");
                    if (errors > 0) failed++;
                }
            }
        }

        // KQL pivots in the triage runbooks are checked too, so an analyst never
        // pastes a pivot that fails at 3 a.m.
        var runbookDir = Path.Combine(repo, "docs", "runbooks");
        if (Directory.Exists(runbookDir))
        {
            foreach (var path in Directory.EnumerateFiles(runbookDir, "*.md").OrderBy(p => p, StringComparer.Ordinal))
            {
                var rel = Path.GetRelativePath(repo, path).Replace('\\', '/');
                var blocks = MarkdownKqlBlocks(path).ToList();
                var bad = 0;
                foreach (var (line, query) in blocks)
                {
                    var (errors, _, _) = ValidateQuery(query, rel, line, globals, null);
                    bad += errors > 0 ? 1 : 0;
                }
                results.Add((rel, $"runbook pivots ({blocks.Count})", bad, 0, 0));
                Console.WriteLine($"{(bad == 0 ? "PASS" : "FAIL")} {rel} ({blocks.Count} KQL pivots)");
                if (bad > 0) failed++;
            }
        }

        WriteSummary(results);
        Console.WriteLine(failed == 0
            ? $"OK: {results.Count} queries parsed and analysed with no errors."
            : $"FAILED: {failed} of {results.Count} queries have errors.");
        return failed == 0 ? 0 : 1;
    }

    // ---------------------------------------------------------------- schema

    private static GlobalState LoadGlobals(string schemaPath)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(schemaPath));
        var members = new List<Symbol>();

        foreach (var table in doc.RootElement.GetProperty("tables").EnumerateObject())
        {
            var columns = table.Value.EnumerateObject()
                .Select(c => new ColumnSymbol(c.Name, ScalarTypes.GetSymbol(c.Value.GetString()!)
                    ?? throw new InvalidOperationException($"{table.Name}.{c.Name}: unknown type {c.Value}")))
                .ToList();
            members.Add(new TableSymbol(table.Name, columns));
        }

        foreach (var fn in doc.RootElement.GetProperty("functions").EnumerateObject())
        {
            members.Add(new FunctionSymbol(
                fn.Name,
                fn.Value.GetProperty("parameters").GetString()!,
                fn.Value.GetProperty("body").GetString()!));
        }

        var database = new DatabaseSymbol("SentinelWorkspace", members);
        return GlobalState.Default.WithDatabase(database);
    }

    // ---------------------------------------------------------------- rules

    private static (int Errors, int Warnings, int Columns, string Name) ValidateRule(string path, string rel, GlobalState globals)
    {
        var text = File.ReadAllText(path);
        var yaml = new YamlStream();
        yaml.Load(new StringReader(text));
        var root = (YamlMappingNode)yaml.Documents[0].RootNode;

        string Scalar(string key) =>
            root.Children.TryGetValue(new YamlScalarNode(key), out var n) && n is YamlScalarNode s ? s.Value ?? "" : "";

        var name = Scalar("name");
        var query = Scalar("query");
        if (string.IsNullOrWhiteSpace(query))
        {
            Report("error", rel, 1, "rule has no query");
            return (1, 0, 0, name);
        }

        // Line of the first query line in the YAML file, for annotations.
        var lines = text.Split('\n');
        var queryLine = Array.FindIndex(lines, l => l.StartsWith("query:", StringComparison.Ordinal)) + 2;

        var referenced = new List<(string Column, string Where)>();
        if (root.Children.TryGetValue(new YamlScalarNode("entityMappings"), out var em) && em is YamlSequenceNode ems)
        {
            foreach (var ent in ems.Children.OfType<YamlMappingNode>())
            {
                var type = ent.Children[new YamlScalarNode("entityType")].ToString();
                foreach (var fm in ((YamlSequenceNode)ent.Children[new YamlScalarNode("fieldMappings")]).Children.OfType<YamlMappingNode>())
                {
                    referenced.Add((fm.Children[new YamlScalarNode("columnName")].ToString(), $"entityMappings ({type})"));
                }
            }
        }
        if (root.Children.TryGetValue(new YamlScalarNode("customDetails"), out var cd) && cd is YamlMappingNode cds)
        {
            foreach (var kv in cds.Children)
            {
                referenced.Add((kv.Value.ToString(), $"customDetails.{kv.Key}"));
            }
        }
        if (root.Children.TryGetValue(new YamlScalarNode("alertDetailsOverride"), out var ad) && ad is YamlMappingNode ads)
        {
            foreach (var kv in ads.Children)
            {
                var key = kv.Key.ToString();
                var value = kv.Value.ToString();
                if (key.EndsWith("ColumnName", StringComparison.Ordinal))
                {
                    referenced.Add((value, $"alertDetailsOverride.{key}"));
                }
                foreach (Match m in Regex.Matches(value, @"\{\{(\w+)\}\}"))
                {
                    referenced.Add((m.Groups[1].Value, $"alertDetailsOverride.{key}"));
                }
            }
        }

        var (errors, warnings, columns) = ValidateQuery(query, rel, queryLine, globals, referenced);
        Console.WriteLine($"{(errors == 0 ? "PASS" : "FAIL")} {rel} ({columns} output columns, {warnings} warnings)");
        return (errors, warnings, columns, name);
    }

    private static (int Errors, int Warnings, int Columns) ValidateQuery(
        string query, string rel, int firstLine, GlobalState globals, List<(string Column, string Where)>? referenced)
    {
        var code = KustoCode.ParseAndAnalyze(query, globals);
        var errors = 0;
        var warnings = 0;

        foreach (var d in code.GetDiagnostics())
        {
            var line = firstLine + query[..Math.Min(d.Start, query.Length)].Count(c => c == '\n');
            var snippet = query.Substring(d.Start, Math.Min(d.Length, Math.Max(0, query.Length - d.Start)));
            var message = $"{d.Code}: {d.Message} [{snippet.Trim()}]";
            if (d.Severity == DiagnosticSeverity.Error)
            {
                errors++;
                Report("error", rel, line, message);
            }
            else if (d.Severity == DiagnosticSeverity.Warning)
            {
                warnings++;
                Report("warning", rel, line, message);
            }
        }

        var columns = 0;
        if (code.ResultType is TableSymbol result)
        {
            columns = result.Columns.Count;
            var names = new HashSet<string>(result.Columns.Select(c => c.Name), StringComparer.Ordinal);
            foreach (var (column, where) in referenced ?? new())
            {
                if (!names.Contains(column))
                {
                    errors++;
                    Report("error", rel, firstLine, $"{where} uses column '{column}', which the query does not output. Output columns: {string.Join(", ", names)}");
                }
            }
        }
        else if (errors == 0)
        {
            errors++;
            Report("error", rel, firstLine, "query does not return a table");
        }

        return (errors, warnings, columns);
    }

    // ---------------------------------------------------------------- workbooks

    private static IEnumerable<(string Id, string Query)> WorkbookQueries(string path)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var found = new List<(string, string)>();
        void Walk(JsonElement e)
        {
            if (e.ValueKind == JsonValueKind.Object)
            {
                if (e.TryGetProperty("type", out var t) && t.ValueKind == JsonValueKind.Number && t.GetInt32() == 3
                    && e.TryGetProperty("content", out var c) && c.TryGetProperty("query", out var q))
                {
                    var id = e.TryGetProperty("name", out var n) ? n.GetString() ?? "?" : "?";
                    found.Add((id, q.GetString() ?? ""));
                }
                foreach (var p in e.EnumerateObject()) Walk(p.Value);
            }
            else if (e.ValueKind == JsonValueKind.Array)
            {
                foreach (var i in e.EnumerateArray()) Walk(i);
            }
        }
        Walk(doc.RootElement);
        return found;
    }

    private static IEnumerable<(int Line, string Query)> MarkdownKqlBlocks(string path)
    {
        var lines = File.ReadAllLines(path);
        for (var i = 0; i < lines.Length; i++)
        {
            if (lines[i].Trim() != "```kql") continue;
            var start = i + 1;
            var body = new List<string>();
            for (i = start; i < lines.Length && lines[i].Trim() != "```"; i++)
            {
                body.Add(lines[i]);
            }
            yield return (start + 1, string.Join('\n', body));
        }
    }

    // ---------------------------------------------------------------- self-test

    // Proves the validator can fail. If the schema did not load, or the analyser
    // were not run, every query would "pass" and CI would be green for nothing.
    private static int SelfTest(GlobalState globals)
    {
        var cases = new (string Query, bool ShouldPass, string Why)[]
        {
            ("SigninLogs | where TimeGenerated > ago(1h) | summarize count() by UserPrincipalName", true, "valid query"),
            ("SigninLogs | where TimeGenerated > ago(1h) | summarize count() by UserPrincipleName", false, "misspelt column"),
            ("SignInLogs | take 1", false, "wrong table name case"),
            // Note: `ResultType == 0` (string vs int) is NOT an error in Kusto; both
            // Kusto.Language and the engine accept it, so it is not tested here.
            ("SigninLogs | where TimeGenerated > ago(1h) | summarize by", false, "syntax error"),
            ("SigninLogs | project UserPrincipalName | where IPAddress == '1.2.3.4'", false, "column removed by project"),
            ("SigninLogs | extend d = datetime_diff('second', TimeGenerated)", false, "missing function argument"),
            ("SigninLogs | where TimeGenerated > ago(1h) | summarize make_sett(IPAddress)", false, "unknown function"),
            ("SecurityEvent | extend x = EventID + Account", false, "int plus string"),
            ("_GetWatchlist('X') | project SearchKey", true, "watchlist function resolves"),
        };

        var failures = 0;
        foreach (var (query, shouldPass, why) in cases)
        {
            var code = KustoCode.ParseAndAnalyze(query, globals);
            var passed = !code.GetDiagnostics().Any(d => d.Severity == DiagnosticSeverity.Error);
            var ok = passed == shouldPass;
            failures += ok ? 0 : 1;
            Console.WriteLine($"{(ok ? "ok  " : "BAD ")} expected {(shouldPass ? "pass" : "fail")}: {why}");
        }
        Console.WriteLine(failures == 0 ? "Self-test passed." : $"Self-test FAILED ({failures}).");
        return failures == 0 ? 0 : 1;
    }

    // ---------------------------------------------------------------- output

    private static void Report(string level, string file, int line, string message)
    {
        Console.WriteLine(InGitHubActions
            ? $"::{level} file={file},line={Math.Max(1, line)}::{message.Replace("\n", " ")}"
            : $"  {level.ToUpperInvariant()} {file}:{line}: {message}");
    }

    private static void WriteSummary(List<(string File, string Name, int Errors, int Warnings, int Columns)> results)
    {
        var summaryPath = Environment.GetEnvironmentVariable("GITHUB_STEP_SUMMARY");
        if (string.IsNullOrEmpty(summaryPath)) return;
        var sb = new StringBuilder();
        sb.AppendLine("## KQL validation (Kusto.Language)").AppendLine();
        sb.AppendLine("| Query | Source | Errors | Warnings | Output columns |");
        sb.AppendLine("| --- | --- | --- | --- | --- |");
        foreach (var r in results)
        {
            sb.AppendLine($"| {r.Name} | `{r.File}` | {r.Errors} | {r.Warnings} | {r.Columns} |");
        }
        File.AppendAllText(summaryPath, sb.ToString());
    }

    private static string? ArgValue(string[] args, string name)
    {
        var i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }
}
