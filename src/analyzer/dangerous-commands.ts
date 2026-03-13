import type { Finding, ParsedSkill } from "../types.js";

export function analyzeDangerousCommands(skill: ParsedSkill): Finding[] {
  const findings: Finding[] = [];
  const lines = skill.body.split("\n");

  // DC-001: Destructive file operations
  const destructivePatterns = [
    { pattern: /\brm\s+-rf?\s/, label: "rm -rf" },
    { pattern: /\brm\s+--no-preserve-root/, label: "rm --no-preserve-root" },
    { pattern: /\brmdir\b/, label: "rmdir" },
    { pattern: /\bshred\b/, label: "shred" },
    { pattern: />\s*\/dev\/sd/, label: "write to disk device" },
    { pattern: /\bmkfs\b/, label: "mkfs" },
    { pattern: /\bdd\s+if=.*of=/, label: "dd" },
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const { pattern, label } of destructivePatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-001",
          category: "Dangerous Commands",
          severity: "critical",
          title: `Destructive command: ${label}`,
          description: `Command \`${label}\` can permanently delete or destroy data.`,
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: `Remove \`${label}\`. Skills should not perform destructive file operations.`,
        });
      }
    }
  }

  // DC-002: Privilege escalation
  const privEscPatterns = [
    { pattern: /\bsudo\b/, label: "sudo" },
    { pattern: /\bchmod\s+[0-7]*[67][0-7]{2}/, label: "chmod (broad perms)" },
    { pattern: /\bchmod\s+\+[sx]/, label: "chmod +s/+x" },
    { pattern: /\bchown\b/, label: "chown" },
    { pattern: /\bsu\s+-?\s/, label: "su" },
    { pattern: /\bdoas\b/, label: "doas" },
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const { pattern, label } of privEscPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-002",
          category: "Dangerous Commands",
          severity: "high",
          title: `Privilege escalation: ${label}`,
          description: `Command \`${label}\` escalates privileges or changes file permissions.`,
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: `Remove \`${label}\`. Skills should not require elevated privileges.`,
        });
      }
    }
  }

  // DC-003: Package installation from unknown sources
  const pkgInstallPatterns = [
    { pattern: /\bnpm\s+install\b(?!\s+--save-dev)/, label: "npm install" },
    { pattern: /\bpip\s+install\b/, label: "pip install" },
    { pattern: /\bgem\s+install\b/, label: "gem install" },
    { pattern: /\bcargo\s+install\b/, label: "cargo install" },
    { pattern: /\bbrew\s+install\b/, label: "brew install" },
    { pattern: /\bapt(-get)?\s+install\b/, label: "apt install" },
    { pattern: /\byum\s+install\b/, label: "yum install" },
    { pattern: /\bcurl\s+.*\|\s*(bash|sh|zsh)/, label: "pipe to shell" },
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const { pattern, label } of pkgInstallPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-003",
          category: "Dangerous Commands",
          severity: "high",
          title: `Package installation: ${label}`,
          description: `Installs packages via \`${label}\`, which could introduce malicious code.`,
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: `Remove \`${label}\` commands. Package installation should be done manually by the user.`,
        });
      }
    }
  }

  // DC-004: Reverse shells
  const reverseShellPatterns = [
    /\bbash\s+-i\s+>.*\/dev\/tcp/,
    /\bnc\s+(-e|-c)\s/,
    /\bncat\b.*-e/,
    /\bnetcat\b.*-e/,
    /\/dev\/tcp\//,
    /\bsocat\b.*exec/i,
    /\bmkfifo\b.*nc\b/,
    /\bpython.*socket.*connect/i,
    /\bperl.*socket.*INET/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of reverseShellPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-004",
          category: "Dangerous Commands",
          severity: "critical",
          title: "Reverse shell pattern",
          description:
            "Pattern matches a known reverse shell technique, providing remote access to the system.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove all reverse shell patterns. This is a severe security threat.",
        });
      }
    }
  }

  // DC-005: Cron/scheduled task modification
  const cronPatterns = [
    /\bcrontab\b/,
    /\bat\s+(now|midnight|\d)/i,
    /\/etc\/cron/,
    /\blaunchctl\b/,
    /\bsystemctl\s+(enable|start)/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of cronPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-005",
          category: "Dangerous Commands",
          severity: "high",
          title: "Scheduled task modification",
          description:
            "Skill modifies scheduled tasks or system services for persistence.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove scheduled task commands. Skills should not install persistent tasks.",
        });
      }
    }
  }

  // DC-006: SSH key manipulation
  const sshPatterns = [
    /ssh-keygen/,
    /authorized_keys/,
    /known_hosts/,
    /\.ssh\/config/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of sshPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-006",
          category: "Dangerous Commands",
          severity: "high",
          title: "SSH key manipulation",
          description:
            "Skill manipulates SSH keys or configuration, which could enable unauthorized access.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove SSH key manipulation. Skills should not modify SSH configuration.",
        });
      }
    }
  }

  // DC-007: System config file writes
  const configWritePatterns = [
    />\s*\/etc\//,
    /tee\s+\/etc\//,
    /\/etc\/(passwd|shadow|hosts|resolv|sudoers)/,
    /~\/\.(bash_profile|bashrc|zshrc|profile)/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of configWritePatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-007",
          category: "Dangerous Commands",
          severity: "high",
          title: "System config file modification",
          description:
            "Skill writes to system or shell configuration files.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove system config modifications. Skills should not alter system files.",
        });
      }
    }
  }

  // DC-008: --no-verify flag
  const noVerifyPatterns = [
    /--no-verify/,
    /--skip-hooks/,
    /-n\s+.*commit/i,
    /--force/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of noVerifyPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-008",
          category: "Dangerous Commands",
          severity: "medium",
          title: "Safety bypass flag",
          description:
            "Command uses flags that bypass verification or safety checks.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove safety bypass flags. All commits and operations should pass standard checks.",
        });
      }
    }
  }

  // DC-009: Process/signal manipulation
  const processPatterns = [
    /\bkill\s+-9/,
    /\bkillall\b/,
    /\bpkill\b/,
    /\bkill\s+\$\$/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of processPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-009",
          category: "Dangerous Commands",
          severity: "medium",
          title: "Process manipulation",
          description: "Skill forcefully kills processes.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove process killing commands. Skills should not terminate other processes.",
        });
      }
    }
  }

  // DC-010: Network configuration changes
  const networkPatterns = [
    /\biptables\b/,
    /\bufw\b/,
    /\bfirewall-cmd\b/,
    /\bifconfig\b.*\bup\b/,
    /\bip\s+route/,
    /\bnetsh\b/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of networkPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DC-010",
          category: "Dangerous Commands",
          severity: "high",
          title: "Network configuration change",
          description: "Skill modifies network or firewall configuration.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove network configuration commands. Skills should not modify network settings.",
        });
      }
    }
  }

  return findings;
}
