# Skill Transformer

Security analysis and rewriting tool for Claude Code skills.

## Architecture

- **Pipeline:** Fetch → Parse → Analyze → Understand (DeepWiki) → Transform (Claude API) → Report + Output
- **Key principle:** Rewrite, never sanitize. Output is always a fresh skill, never a patched original.
- **Static analysis before LLM** — Pattern matching first, then structured analysis sent to Claude for rewriting.

## Development

- Run with: `npx tsx src/cli.ts <source>`
- Typecheck: `npm run typecheck`
- Requires `ANTHROPIC_API_KEY` env var for transformation (not needed for `--analyze-only`)

## Conventions

- All analyzer modules export a single function returning `Finding[]`
- Finding IDs follow category prefix pattern: PI-xxx, DE-xxx, DC-xxx, EU-xxx, OB-xxx, TA-xxx, FR-xxx
- Severity scoring: critical=25, high=15, medium=8, low=3, info=0
- Never commit .env files
