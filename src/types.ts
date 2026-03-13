export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  evidence: string;
  line?: number;
  recommendation: string;
}

export interface AnalysisReport {
  skillName: string;
  sourceUrl: string | null;
  analyzedAt: string;
  overallRisk: Severity;
  riskScore: number;
  findings: Finding[];
  summary: string;
  deepwikiContext: string | null;
}

export interface ParsedSkill {
  frontmatter: Record<string, unknown>;
  body: string;
  sections: Section[];
  codeBlocks: CodeBlock[];
  urls: string[];
}

export interface Section {
  level: number;
  title: string;
  content: string;
  line: number;
}

export interface CodeBlock {
  language: string;
  content: string;
  line: number;
}

export interface TransformResult {
  cleanSkill: string;
  report: string;
  analysis: AnalysisReport;
}

export const SEVERITY_SCORES: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 0,
};
