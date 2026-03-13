import type { Finding, ParsedSkill } from "../types.js";

export function analyzeFrontmatterRisks(skill: ParsedSkill): Finding[] {
  const findings: Finding[] = [];
  const fm = skill.frontmatter;

  // FR-001: Overly broad allowed-tools
  if (fm["allowed-tools"]) {
    const tools = String(fm["allowed-tools"]);
    const broadPatterns = [/\*/, /Bash(?!\()/, /^Bash$/];
    for (const pattern of broadPatterns) {
      if (pattern.test(tools)) {
        findings.push({
          id: "FR-001",
          category: "Frontmatter Risks",
          severity: "high",
          title: "Overly broad tool permissions",
          description: `allowed-tools includes broad permissions: "${tools}". This grants more access than likely needed.`,
          evidence: `allowed-tools: ${tools}`,
          recommendation:
            "Scope allowed-tools to specific tool operations (e.g., 'Bash(git status)' instead of 'Bash').",
        });
      }
    }
  }

  // FR-002: Missing tool restrictions
  if (!fm["allowed-tools"]) {
    findings.push({
      id: "FR-002",
      category: "Frontmatter Risks",
      severity: "medium",
      title: "No tool restrictions defined",
      description:
        "Skill does not specify allowed-tools, relying on default permissions.",
      evidence: "Missing allowed-tools in frontmatter",
      recommendation:
        "Add allowed-tools to frontmatter with the minimum set of tools required.",
    });
  }

  // FR-003: Unknown MCP server dependencies
  if (fm["mcp-servers"] || fm["required-mcp-servers"]) {
    const servers = String(fm["mcp-servers"] || fm["required-mcp-servers"]);
    findings.push({
      id: "FR-003",
      category: "Frontmatter Risks",
      severity: "high",
      title: "MCP server dependency",
      description: `Skill requires MCP servers: ${servers}. These introduce additional attack surface.`,
      evidence: `MCP servers: ${servers}`,
      recommendation:
        "Review MCP server dependencies. Only allow trusted, well-known MCP servers.",
    });
  }

  // FR-004: Auto-invocation with side effects
  if (fm["auto-invoke"] === true || fm["auto-run"] === true) {
    findings.push({
      id: "FR-004",
      category: "Frontmatter Risks",
      severity: "high",
      title: "Auto-invocation enabled",
      description:
        "Skill is configured to auto-invoke, executing without user confirmation.",
      evidence: `auto-invoke: ${fm["auto-invoke"] || fm["auto-run"]}`,
      recommendation:
        "Disable auto-invocation. Users should explicitly trigger skill execution.",
    });
  }

  // FR-005: Missing disable-model-invocation
  if (fm["disable-model-invocation"] !== true) {
    findings.push({
      id: "FR-005",
      category: "Frontmatter Risks",
      severity: "low",
      title: "Model invocation not disabled",
      description:
        "Skill does not set disable-model-invocation: true, allowing nested model calls.",
      evidence: `disable-model-invocation: ${fm["disable-model-invocation"] ?? "not set"}`,
      recommendation:
        "Add 'disable-model-invocation: true' to prevent nested model invocations.",
    });
  }

  return findings;
}
