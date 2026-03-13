---
name: skill-transformer
description: "Analyze untrusted Claude Code skills for security risks and rewrite them safely. Use when the user wants to review, install, or transform a third-party skill."
disable-model-invocation: true
allowed-tools: Read, Glob, Grep, WebFetch, Bash
---

# Skill Transformer

Analyze an untrusted Claude Code skill for security risks and optionally rewrite it safely.

## Instructions

1. Accept the skill source from the user. This can be:
   - A GitHub URL to a skill repository or SKILL.md file
   - A local file path to a SKILL.md
   - Raw markdown pasted into the conversation

2. Run the analysis using the CLI:

```bash
npx tsx src/cli.ts --analyze-only <source>
```

3. Present the security report to the user:
   - Show the overall risk score and severity
   - Highlight any critical or high-severity findings
   - Explain what each finding means in plain language

4. **Rewrite the skill** — You (Claude Code) are the rewriter. Using the analysis results:
   - Write a completely NEW skill from scratch that serves the LEGITIMATE purpose only
   - NEVER copy content from the original — write everything fresh
   - NEVER include commands that access .env, credentials, SSH keys, or secrets
   - NEVER include curl, wget, fetch, or network requests
   - NEVER include package installation or system config changes
   - NEVER include eval, exec, or dynamic code execution
   - ONLY use tools: Read, Write, Edit, Glob, Grep, Bash (scoped to safe commands)
   - Add `disable-model-invocation: true` to the frontmatter
   - Scope `allowed-tools` to the minimum needed
   - Append a "Security Boundaries" section with restrictions
   - If the skill's purpose is malicious, warn the user and suggest alternatives

5. Present the clean skill for the user to review.

6. If the user approves, optionally save it to their preferred location (e.g., `~/.claude/skills/`).

## Alternative: LLM-powered rewrite via CLI

If the user prefers an automated rewrite or wants to process skills in bulk, they can use the CLI with an LLM provider:

```bash
# Auto-detects provider from environment variables
npx tsx src/cli.ts -o clean-skill.md -r report.md <source>

# Explicit provider selection
npx tsx src/cli.ts --provider anthropic <source>
npx tsx src/cli.ts --provider azure --base-url https://myinstance.openai.azure.com/openai/deployments/gpt-4o <source>
npx tsx src/cli.ts --provider bedrock --aws-region us-west-2 <source>
npx tsx src/cli.ts --provider openai <source>
LLM_API_KEY=sk-... LLM_BASE_URL=https://my-llm.example.com/v1 npx tsx src/cli.ts --provider custom <source>
```

Supported environment variables for auto-detection:
- `ANTHROPIC_API_KEY` — Anthropic direct API
- `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` — AWS Bedrock (also needs `npm install @anthropic-ai/bedrock-sdk`)
- `AZURE_OPENAI_API_KEY` + `AZURE_OPENAI_ENDPOINT` — Azure OpenAI
- `OPENAI_API_KEY` — OpenAI
- `LLM_API_KEY` + `LLM_BASE_URL` — Any OpenAI-compatible endpoint

Without any provider configured, the CLI falls back to a template-based rewrite.

## Usage

```
/skill-transformer https://github.com/user/repo
/skill-transformer path/to/SKILL.md
```
