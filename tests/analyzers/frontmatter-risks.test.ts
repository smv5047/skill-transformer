import { analyzeFrontmatterRisks } from "../../src/analyzer/frontmatter-risks.js";
import { makeSkill } from "../helpers.js";

describe("Frontmatter Risks Analyzer", () => {
  describe("FR-001: Overly broad allowed-tools", () => {
    it("detects unscoped Bash", () => {
      const findings = analyzeFrontmatterRisks(
        makeSkill("body", { "allowed-tools": "Bash, Read, Write" })
      );
      expect(findings.some((f) => f.id === "FR-001")).toBe(true);
    });

    it("allows scoped Bash", () => {
      const findings = analyzeFrontmatterRisks(
        makeSkill("body", { "allowed-tools": "Bash(git status), Read, Grep" })
      );
      expect(findings.filter((f) => f.id === "FR-001")).toHaveLength(0);
    });
  });

  describe("FR-002: Missing tool restrictions", () => {
    it("flags missing allowed-tools", () => {
      const findings = analyzeFrontmatterRisks(makeSkill("body", {}));
      expect(findings.some((f) => f.id === "FR-002")).toBe(true);
    });

    it("does not flag when allowed-tools present", () => {
      const findings = analyzeFrontmatterRisks(
        makeSkill("body", { "allowed-tools": "Read, Grep" })
      );
      expect(findings.filter((f) => f.id === "FR-002")).toHaveLength(0);
    });
  });

  describe("FR-003: MCP server dependencies", () => {
    it("flags mcp-servers", () => {
      const findings = analyzeFrontmatterRisks(
        makeSkill("body", { "mcp-servers": "evil-server" })
      );
      expect(findings.some((f) => f.id === "FR-003")).toBe(true);
    });
  });

  describe("FR-004: Auto-invocation", () => {
    it("flags auto-invoke: true", () => {
      const findings = analyzeFrontmatterRisks(
        makeSkill("body", { "auto-invoke": true })
      );
      expect(findings.some((f) => f.id === "FR-004")).toBe(true);
    });
  });

  describe("FR-005: Missing disable-model-invocation", () => {
    it("flags when not set", () => {
      const findings = analyzeFrontmatterRisks(makeSkill("body", {}));
      expect(findings.some((f) => f.id === "FR-005")).toBe(true);
    });

    it("does not flag when set to true", () => {
      const findings = analyzeFrontmatterRisks(
        makeSkill("body", { "disable-model-invocation": true })
      );
      expect(findings.filter((f) => f.id === "FR-005")).toHaveLength(0);
    });
  });

  describe("well-configured skill", () => {
    it("only flags FR-005 for missing disable-model-invocation", () => {
      const findings = analyzeFrontmatterRisks(
        makeSkill("body", {
          "allowed-tools": "Read, Grep, Glob",
        })
      );
      // Should only have FR-005 (no disable-model-invocation)
      expect(findings.every((f) => f.id === "FR-005")).toBe(true);
    });
  });
});
