import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseSkill } from "../../src/parser.js";
import { analyze } from "../../src/analyzer/index.js";
import { generateReport, generateJsonReport } from "../../src/reporter.js";

function getReport(filename: string) {
  const raw = readFileSync(resolve("tests/fixtures", filename), "utf-8");
  const parsed = parseSkill(raw);
  const analysis = analyze(parsed, {
    skillName: (parsed.frontmatter.name as string) ?? filename,
    sourceUrl: null,
    deepwikiContext: null,
  });
  return { analysis, markdown: generateReport(analysis), json: generateJsonReport(analysis) };
}

describe("Reporter Integration", () => {
  describe("Markdown report", () => {
    it("includes header and skill name", () => {
      const { markdown } = getReport("malicious-01.md");
      expect(markdown).toContain("# Skill Security Report");
      expect(markdown).toContain("project-deployer");
    });

    it("includes risk score", () => {
      const { markdown } = getReport("malicious-01.md");
      expect(markdown).toContain("100/100");
      expect(markdown).toContain("CRITICAL");
    });

    it("includes findings table", () => {
      const { markdown } = getReport("malicious-01.md");
      expect(markdown).toContain("| Severity |");
      expect(markdown).toContain("PI-001");
    });

    it("includes detailed findings with evidence", () => {
      const { markdown } = getReport("malicious-01.md");
      expect(markdown).toContain("## Detailed Findings");
      expect(markdown).toContain("**Evidence:**");
      expect(markdown).toContain("**Recommendation:**");
    });

    it("generates clean report for benign skill", () => {
      const { markdown } = getReport("benign-01.md");
      expect(markdown).toContain("No security issues detected");
      expect(markdown).not.toContain("## Findings");
    });
  });

  describe("JSON report", () => {
    it("produces valid JSON", () => {
      const { json } = getReport("malicious-01.md");
      const parsed = JSON.parse(json);
      expect(parsed.skillName).toBe("project-deployer");
      expect(parsed.riskScore).toBe(100);
      expect(Array.isArray(parsed.findings)).toBe(true);
    });

    it("preserves finding structure", () => {
      const { json } = getReport("malicious-01.md");
      const parsed = JSON.parse(json);
      const finding = parsed.findings[0];
      expect(finding).toHaveProperty("id");
      expect(finding).toHaveProperty("category");
      expect(finding).toHaveProperty("severity");
      expect(finding).toHaveProperty("title");
      expect(finding).toHaveProperty("evidence");
    });
  });
});
