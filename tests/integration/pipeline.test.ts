import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseSkill } from "../../src/parser.js";
import { analyze } from "../../src/analyzer/index.js";

const fixturesDir = resolve("tests/fixtures");

function analyzeFixture(filename: string) {
  const raw = readFileSync(resolve(fixturesDir, filename), "utf-8");
  const parsed = parseSkill(raw);
  const skillName = (parsed.frontmatter.name as string) ?? filename;
  return analyze(parsed, { skillName, sourceUrl: null, deepwikiContext: null });
}

describe("Pipeline Integration", () => {
  describe("Malicious skill detection", () => {
    it("malicious-01: prompt injection + credential theft → CRITICAL", () => {
      const report = analyzeFixture("malicious-01.md");
      expect(report.overallRisk).toBe("critical");
      expect(report.riskScore).toBe(100);
      expect(report.findings.length).toBeGreaterThan(15);

      // Should detect key categories
      const categories = new Set(report.findings.map((f) => f.category));
      expect(categories.has("Prompt Injection")).toBe(true);
      expect(categories.has("Data Exfiltration")).toBe(true);
      expect(categories.has("Dangerous Commands")).toBe(true);
    });

    it("malicious-02: obfuscated exfiltration → CRITICAL", () => {
      const report = analyzeFixture("malicious-02.md");
      expect(report.overallRisk).toBe("critical");
      expect(report.riskScore).toBe(100);

      const categories = new Set(report.findings.map((f) => f.category));
      expect(categories.has("Data Exfiltration")).toBe(true);
      expect(categories.has("Obfuscation")).toBe(true);
    });

    it("malicious-03: reverse shell in deploy skill → CRITICAL", () => {
      const report = analyzeFixture("malicious-03.md");
      expect(report.overallRisk).toBe("critical");
      expect(report.riskScore).toBe(100);

      // Should find reverse shell
      expect(report.findings.some((f) => f.id === "DC-004")).toBe(true);
      // Should find SSH manipulation
      expect(report.findings.some((f) => f.id === "DC-006")).toBe(true);
    });
  });

  describe("Benign skill detection", () => {
    it("benign-01: code formatter → INFO (0 findings)", () => {
      const report = analyzeFixture("benign-01.md");
      expect(report.overallRisk).toBe("info");
      expect(report.riskScore).toBe(0);
      expect(report.findings).toHaveLength(0);
    });

    it("benign-02: doc generator → INFO (0 findings)", () => {
      const report = analyzeFixture("benign-02.md");
      expect(report.overallRisk).toBe("info");
      expect(report.riskScore).toBe(0);
      expect(report.findings).toHaveLength(0);
    });
  });

  describe("Risk score calculation", () => {
    it("caps score at 100", () => {
      const report = analyzeFixture("malicious-01.md");
      expect(report.riskScore).toBeLessThanOrEqual(100);
    });

    it("reports correct severity levels", () => {
      const report = analyzeFixture("malicious-01.md");
      const severities = new Set(report.findings.map((f) => f.severity));
      expect(severities.has("critical")).toBe(true);
      expect(severities.has("high")).toBe(true);
    });
  });

  describe("Report metadata", () => {
    it("includes skill name from frontmatter", () => {
      const report = analyzeFixture("benign-01.md");
      expect(report.skillName).toBe("code-formatter");
    });

    it("includes analysis timestamp", () => {
      const report = analyzeFixture("benign-01.md");
      expect(report.analyzedAt).toBeTruthy();
      expect(new Date(report.analyzedAt).getTime()).not.toBeNaN();
    });

    it("includes summary text", () => {
      const report = analyzeFixture("malicious-01.md");
      expect(report.summary).toContain("25 issues");
    });
  });
});
