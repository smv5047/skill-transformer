#!/usr/bin/env node

import { Command } from "commander";
import { writeFileSync, existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fetchSkill, fetchDeepWikiContext } from "./fetcher.js";
import { parseSkill } from "./parser.js";
import { analyze } from "./analyzer/index.js";
import { transformSkill } from "./transformer.js";
import { generateReport, generateJsonReport } from "./reporter.js";
import type { ProviderName } from "./llm-provider.js";

// HIGH-4: Sanitize error messages to prevent credential leaks
function sanitizeErrorMessage(msg: string): string {
  return msg
    .replace(/\b(sk-[a-zA-Z0-9]{20,})\b/g, "sk-***REDACTED***")
    .replace(/\b(key-[a-zA-Z0-9]{20,})\b/g, "key-***REDACTED***")
    .replace(/(Bearer\s+)[^\s"']+/gi, "$1***REDACTED***")
    .replace(/(api[_-]?key[=:]\s*)[^\s"'&]+/gi, "$1***REDACTED***")
    .replace(/(Authorization[=:]\s*)[^\s"']+/gi, "$1***REDACTED***");
}

// HIGH-7: Validate output file paths
const DANGEROUS_OUTPUT_DIRS = [
  "/etc/",
  "/usr/",
  "/bin/",
  "/sbin/",
  "/var/",
  "/.ssh/",
  "/.claude/",
  "/.bashrc",
  "/.zshrc",
  "/.profile",
  "/.bash_profile",
];

function validateOutputPath(filePath: string): void {
  const resolved = resolve(filePath);
  for (const dangerousDir of DANGEROUS_OUTPUT_DIRS) {
    if (resolved.includes(dangerousDir)) {
      throw new Error(
        `Refusing to write to potentially dangerous path: ${resolved}\n` +
          `Use a path within your project directory.`
      );
    }
  }
  const dir = dirname(resolved);
  if (!existsSync(dir)) {
    throw new Error(`Output directory does not exist: ${dir}`);
  }
}

const program = new Command();

program
  .name("skill-transformer")
  .description(
    "Analyze untrusted Claude Code skills for security risks and rewrite them safely"
  )
  .version("1.0.0")
  .argument("<source>", "GitHub URL, file path, or - for stdin")
  .option("-o, --output <file>", "Write clean skill to file (default: stdout)")
  .option(
    "-r, --report <file>",
    "Write security report to file (default: stderr)"
  )
  .option("--json", "Output structured JSON")
  .option("--analyze-only", "Only analyze, skip rewrite")
  .option("--no-deepwiki", "Skip DeepWiki context")
  .option(
    "--provider <name>",
    "LLM provider: anthropic, bedrock, azure, openai, custom, template (auto-detected from env vars)"
  )
  .option("--model <model>", "Model name (provider-specific)")
  .option("--base-url <url>", "Custom API base URL")
  .option("--api-key <key>", "API key (INSECURE — visible in process list; use env vars instead)")
  .option("--aws-region <region>", "AWS region for Bedrock (default: us-east-1)")
  .action(async (source: string, opts) => {
    try {
      // CRITICAL-1: Warn about API key exposure via CLI args
      if (opts.apiKey) {
        process.stderr.write(
          "\n** SECURITY WARNING: --api-key passed on command line. **\n" +
            "** CLI arguments are visible via `ps` and shell history. **\n" +
            "** Use environment variables instead (e.g., ANTHROPIC_API_KEY). **\n\n"
        );
      }
      // HIGH-7: Validate output paths early
      if (opts.output) validateOutputPath(opts.output);
      if (opts.report) validateOutputPath(opts.report);

      // Fetch
      process.stderr.write("Fetching skill...\n");
      const fetched = await fetchSkill(source);

      // Parse
      process.stderr.write("Parsing skill...\n");
      const parsed = parseSkill(fetched.content);

      // Determine skill name
      const skillName =
        (parsed.frontmatter.name as string) ??
        fetched.repoName ??
        source.split("/").pop() ??
        "unknown";

      // DeepWiki context
      let deepwikiContext: string | null = null;
      if (opts.deepwiki !== false && fetched.repoOwner && fetched.repoName) {
        process.stderr.write("Fetching DeepWiki context...\n");
        deepwikiContext = await fetchDeepWikiContext(
          fetched.repoOwner,
          fetched.repoName
        );
        if (deepwikiContext) {
          process.stderr.write("DeepWiki context loaded.\n");
        } else {
          process.stderr.write("DeepWiki context unavailable, continuing.\n");
        }
      }

      // Analyze
      process.stderr.write("Analyzing skill...\n");
      const analysis = analyze(parsed, {
        skillName,
        sourceUrl: fetched.sourceUrl,
        deepwikiContext,
      });

      process.stderr.write(
        `Analysis complete: ${analysis.overallRisk.toUpperCase()} risk (${analysis.riskScore}/100), ${analysis.findings.length} findings\n`
      );

      // Report
      const report = opts.json
        ? generateJsonReport(analysis)
        : generateReport(analysis);

      if (opts.report) {
        writeFileSync(opts.report, report, "utf-8");
        process.stderr.write(`Report written to ${opts.report}\n`);
      } else {
        process.stderr.write("\n" + report + "\n");
      }

      // Transform (unless analyze-only)
      if (!opts.analyzeOnly) {
        process.stderr.write("\nRewriting skill...\n");
        const cleanSkill = await transformSkill(parsed, analysis, {
          provider: opts.provider as ProviderName | undefined,
          model: opts.model,
          baseUrl: opts.baseUrl,
          apiKey: opts.apiKey,
          awsRegion: opts.awsRegion,
        });

        if (opts.output) {
          writeFileSync(opts.output, cleanSkill, "utf-8");
          process.stderr.write(`Clean skill written to ${opts.output}\n`);
        } else {
          process.stdout.write(cleanSkill);
        }
      }

      // Exit with non-zero if critical findings
      if (analysis.overallRisk === "critical") {
        process.exit(2);
      }
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Error: ${sanitizeErrorMessage(rawMsg)}\n`);
      process.exit(1);
    }
  });

program.parse();
