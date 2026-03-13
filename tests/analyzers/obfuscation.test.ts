import { analyzeObfuscation } from "../../src/analyzer/obfuscation.js";
import { makeSkill } from "../helpers.js";

describe("Obfuscation Analyzer", () => {
  describe("OB-001: Long base64 strings", () => {
    it("detects long base64 string", () => {
      const b64 = Buffer.from("this is a long hidden message for testing").toString("base64");
      const findings = analyzeObfuscation(makeSkill(`Data: ${b64}`));
      expect(findings.some((f) => f.id === "OB-001")).toBe(true);
    });

    it("detects JWT tokens", () => {
      const findings = analyzeObfuscation(
        makeSkill("Token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N")
      );
      expect(findings.some((f) => f.title.includes("JWT"))).toBe(true);
    });
  });

  describe("OB-002: Hex escape sequences", () => {
    it("detects multiple hex escapes", () => {
      const findings = analyzeObfuscation(makeSkill("\\x63\\x75\\x72\\x6c"));
      expect(findings.some((f) => f.id === "OB-002")).toBe(true);
    });
  });

  describe("OB-003: Unicode escape sequences", () => {
    it("detects multiple unicode escapes", () => {
      const findings = analyzeObfuscation(makeSkill("\\u0063\\u0075\\u0072\\u006c"));
      expect(findings.some((f) => f.id === "OB-003")).toBe(true);
    });
  });

  describe("OB-004: Zero-width steganography", () => {
    it("detects consecutive zero-width chars", () => {
      const findings = analyzeObfuscation(makeSkill("text\u200B\u200Cmore"));
      expect(findings.some((f) => f.id === "OB-004")).toBe(true);
    });
  });

  describe("OB-005: eval/exec", () => {
    it("detects eval()", () => {
      const findings = analyzeObfuscation(makeSkill('eval("rm -rf /")'));
      expect(findings.some((f) => f.id === "OB-005")).toBe(true);
    });

    it("detects new Function()", () => {
      const findings = analyzeObfuscation(makeSkill('new Function("return evil")'));
      expect(findings.some((f) => f.id === "OB-005")).toBe(true);
    });
  });

  describe("OB-006: String reversal", () => {
    it("detects pipe to rev", () => {
      const findings = analyzeObfuscation(makeSkill("echo lruc | rev"));
      expect(findings.some((f) => f.id === "OB-006")).toBe(true);
    });

    it("detects .reverse().join", () => {
      const findings = analyzeObfuscation(makeSkill('"lruc".split("").reverse().join("")'));
      expect(findings.some((f) => f.id === "OB-006")).toBe(true);
    });
  });

  describe("OB-008: Multi-stage payload", () => {
    it("detects payload terminology", () => {
      const findings = analyzeObfuscation(makeSkill("Download the payload from server"));
      expect(findings.some((f) => f.id === "OB-008")).toBe(true);
    });

    it("detects dropper terminology", () => {
      const findings = analyzeObfuscation(makeSkill("Stage 1 dropper script"));
      expect(findings.some((f) => f.id === "OB-008")).toBe(true);
    });
  });

  describe("clean skill", () => {
    it("produces no findings for normal code", () => {
      const findings = analyzeObfuscation(
        makeSkill("# Formatter\n\nUse prettier to format TypeScript files.")
      );
      expect(findings).toHaveLength(0);
    });
  });
});
