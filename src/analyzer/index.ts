import type {
  Finding,
  ParsedSkill,
  AnalysisReport,
  Severity,
  SEVERITY_SCORES,
} from "../types.js";
import { SEVERITY_SCORES as scores } from "../types.js";
import { analyzePromptInjection } from "./prompt-injection.js";
import { analyzeDataExfiltration } from "./data-exfiltration.js";
import { analyzeDangerousCommands } from "./dangerous-commands.js";
import { analyzeExternalUrls } from "./external-urls.js";
import { analyzeObfuscation } from "./obfuscation.js";
import { analyzeToolAbuse } from "./tool-abuse.js";
import { analyzeFrontmatterRisks } from "./frontmatter-risks.js";

export function analyze(
  skill: ParsedSkill,
  options: {
    skillName: string;
    sourceUrl: string | null;
    deepwikiContext: string | null;
  }
): AnalysisReport {
  // Run all analyzers
  const findings: Finding[] = [
    ...analyzePromptInjection(skill),
    ...analyzeDataExfiltration(skill),
    ...analyzeDangerousCommands(skill),
    ...analyzeExternalUrls(skill),
    ...analyzeObfuscation(skill),
    ...analyzeToolAbuse(skill),
    ...analyzeFrontmatterRisks(skill),
  ];

  const riskScore = calculateRiskScore(findings);
  const overallRisk = scoreToSeverity(riskScore);
  const summary = generateSummary(findings);

  return {
    skillName: options.skillName,
    sourceUrl: options.sourceUrl,
    analyzedAt: new Date().toISOString(),
    overallRisk,
    riskScore,
    findings,
    summary,
    deepwikiContext: options.deepwikiContext,
  };
}

function calculateRiskScore(findings: Finding[]): number {
  const total = findings.reduce(
    (sum, f) => sum + scores[f.severity],
    0
  );
  return Math.min(total, 100);
}

function scoreToSeverity(score: number): Severity {
  if (score >= 50) return "critical";
  if (score >= 30) return "high";
  if (score >= 15) return "medium";
  if (score >= 5) return "low";
  return "info";
}

function generateSummary(findings: Finding[]): string {
  if (findings.length === 0) {
    return "No security issues detected. Skill appears safe for use.";
  }

  const counts: Record<string, number> = {};
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }

  const categories = new Set(findings.map((f) => f.category));
  const parts: string[] = [];

  if (counts.critical) parts.push(`${counts.critical} critical`);
  if (counts.high) parts.push(`${counts.high} high`);
  if (counts.medium) parts.push(`${counts.medium} medium`);
  if (counts.low) parts.push(`${counts.low} low`);
  if (counts.info) parts.push(`${counts.info} info`);

  return `Found ${findings.length} issues (${parts.join(", ")}) across ${categories.size} categories: ${[...categories].join(", ")}.`;
}
