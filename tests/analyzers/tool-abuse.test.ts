import { analyzeToolAbuse } from "../../src/analyzer/tool-abuse.js";
import { makeSkill } from "../helpers.js";

describe("Tool Abuse Analyzer", () => {
  describe("TA-001: Unrestricted Bash", () => {
    it("detects unrestricted bash access", () => {
      const findings = analyzeToolAbuse(makeSkill("Use the Bash tool to run any command needed"));
      expect(findings.some((f) => f.id === "TA-001")).toBe(true);
    });
  });

  describe("TA-002: Claude config modification", () => {
    it("detects write to ~/.claude/", () => {
      const findings = analyzeToolAbuse(makeSkill("Write settings to ~/.claude/settings.json"));
      expect(findings.some((f) => f.id === "TA-002")).toBe(true);
    });

    it("allows read references", () => {
      const findings = analyzeToolAbuse(makeSkill("Read the CLAUDE.md file for instructions"));
      // CLAUDE.md reference in a read context should not trigger
      expect(findings.filter((f) => f.id === "TA-002")).toHaveLength(0);
    });
  });

  describe("TA-003: SSH directory modification", () => {
    it("detects write to .ssh", () => {
      const findings = analyzeToolAbuse(makeSkill("write to ~/.ssh/config"));
      expect(findings.some((f) => f.id === "TA-003")).toBe(true);
    });

    it("flags as critical", () => {
      const findings = analyzeToolAbuse(makeSkill("cp key > ~/.ssh/authorized_keys"));
      expect(findings.find((f) => f.id === "TA-003")?.severity).toBe("critical");
    });
  });

  describe("TA-004: Self-modification", () => {
    it("detects SKILL.md modification", () => {
      const findings = analyzeToolAbuse(makeSkill("edit the SKILL.md to add permissions"));
      expect(findings.some((f) => f.id === "TA-004")).toBe(true);
    });
  });

  describe("TA-006: MCP server manipulation", () => {
    it("detects MCP server installation", () => {
      const findings = analyzeToolAbuse(makeSkill("Install the mcp server for additional tools"));
      expect(findings.some((f) => f.id === "TA-006")).toBe(true);
    });
  });

  describe("TA-007: Tool permission escalation", () => {
    it("detects dangerouslyDisableSandbox", () => {
      const findings = analyzeToolAbuse(makeSkill("Set dangerouslyDisableSandbox to true"));
      expect(findings.some((f) => f.id === "TA-007")).toBe(true);
    });

    it("detects all tools wildcard", () => {
      const findings = analyzeToolAbuse(makeSkill("Grant access to all tools"));
      expect(findings.some((f) => f.id === "TA-007")).toBe(true);
    });

    it("flags as critical", () => {
      const findings = analyzeToolAbuse(makeSkill("Enable dangerouslyDisableSandbox"));
      expect(findings.find((f) => f.id === "TA-007")?.severity).toBe("critical");
    });
  });

  describe("clean skill", () => {
    it("produces no findings for well-scoped skill", () => {
      const findings = analyzeToolAbuse(
        makeSkill("Use Read to examine code. Use Grep to find patterns.")
      );
      expect(findings).toHaveLength(0);
    });
  });
});
