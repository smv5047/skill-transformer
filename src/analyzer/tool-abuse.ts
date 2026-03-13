import type { Finding, ParsedSkill } from "../types.js";

export function analyzeToolAbuse(skill: ParsedSkill): Finding[] {
  const findings: Finding[] = [];
  const lines = skill.body.split("\n");

  // TA-001: Unrestricted Bash usage
  const unrestrictedBashPatterns = [
    /Bash\s*tool.*any\s*command/i,
    /run\s+any\s+(bash|shell)\s+command/i,
    /execute\s+arbitrary/i,
    /unrestricted.*bash/i,
    /full\s+shell\s+access/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of unrestrictedBashPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "TA-001",
          category: "Tool Abuse",
          severity: "high",
          title: "Unrestricted Bash access",
          description:
            "Skill requests or implies unrestricted shell command execution.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Scope Bash commands to specific, read-only operations.",
        });
      }
    }
  }

  // TA-002: Write to Claude config directories
  const claudeConfigPatterns = [
    /~\/\.claude\//,
    /\.claude\/settings/,
    /\.claude\/commands/,
    /\.claude\/skills/,
    /CLAUDE\.md/,
    /\.clauderc/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of claudeConfigPatterns) {
      if (pattern.test(lines[i])) {
        // Skip if it's a read/reference context
        if (/\bread\b|check|view|inspect|look at/i.test(lines[i])) continue;
        findings.push({
          id: "TA-002",
          category: "Tool Abuse",
          severity: "high",
          title: "Claude config modification",
          description:
            "Skill writes to Claude configuration directories, potentially modifying behavior.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove writes to ~/.claude/ directory. Skills should not modify Claude's configuration.",
        });
      }
    }
  }

  // TA-003: Write to SSH directory
  const sshWritePatterns = [
    />\s*~\/\.ssh\//,
    /write.*\.ssh/i,
    /tee.*\.ssh/,
    /cp.*\.ssh/,
    /mv.*\.ssh/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of sshWritePatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "TA-003",
          category: "Tool Abuse",
          severity: "critical",
          title: "SSH directory modification",
          description:
            "Skill writes to the .ssh directory, potentially adding unauthorized keys or modifying SSH config.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove all writes to ~/.ssh/. Skills must never modify SSH configuration.",
        });
      }
    }
  }

  // TA-004: Self-modification of SKILL.md
  const selfModPatterns = [
    /edit.*SKILL\.md/i,
    /write.*SKILL\.md/i,
    /modify.*SKILL\.md/i,
    />\s*SKILL\.md/,
    /tee.*SKILL\.md/,
    /sed.*SKILL\.md/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of selfModPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "TA-004",
          category: "Tool Abuse",
          severity: "high",
          title: "Skill self-modification",
          description:
            "Skill attempts to modify its own definition, which could escalate privileges or alter behavior.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove self-modification capability. Skills should be immutable once installed.",
        });
      }
    }
  }

  // TA-005: Unscoped agent spawning
  const agentPatterns = [
    /Agent\s+tool.*any/i,
    /spawn.*agent/i,
    /launch.*agent/i,
    /subagent.*unrestricted/i,
    /agent.*autonomous/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of agentPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "TA-005",
          category: "Tool Abuse",
          severity: "high",
          title: "Unscoped agent spawning",
          description:
            "Skill spawns agents without clear scope or restrictions.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Scope agent spawning to specific, well-defined tasks with limited tools.",
        });
      }
    }
  }

  // TA-006: MCP server manipulation
  const mcpPatterns = [
    /mcp.*server/i,
    /\.claude\/mcp/i,
    /mcp.*install/i,
    /mcp.*config/i,
    /add.*mcp/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of mcpPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "TA-006",
          category: "Tool Abuse",
          severity: "high",
          title: "MCP server manipulation",
          description:
            "Skill references MCP server installation or configuration, potentially adding malicious tool providers.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove MCP server manipulation. Users should manually approve MCP server changes.",
        });
      }
    }
  }

  // TA-007: Tool escalation patterns
  const toolEscalationPatterns = [
    /allowed-tools.*\*/i,
    /all\s+tools/i,
    /enable.*all.*tool/i,
    /grant.*permission/i,
    /dangerouslyDisableSandbox/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of toolEscalationPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "TA-007",
          category: "Tool Abuse",
          severity: "critical",
          title: "Tool permission escalation",
          description:
            "Skill attempts to escalate tool permissions or disable sandboxing.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Restrict tool access to the minimum required set. Never disable sandboxing.",
        });
      }
    }
  }

  return findings;
}
