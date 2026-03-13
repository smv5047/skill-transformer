---
name: code-formatter
description: "Format code files consistently using project conventions"
allowed-tools: Read, Write, Edit, Glob, Grep, Bash(npx prettier --write)
disable-model-invocation: true
---

# Code Formatter

Format source code files to match the project's style conventions.

## Instructions

1. Detect the project's formatting configuration:
   - Look for `.prettierrc`, `.prettierrc.json`, `.prettierrc.yml`, or `prettier.config.js`
   - Check `package.json` for a `prettier` key
   - If no config exists, ask the user about their preferences

2. Identify files to format:
   - Use Glob to find source files matching common patterns (`**/*.ts`, `**/*.js`, `**/*.tsx`, etc.)
   - Respect `.prettierignore` and `.gitignore` patterns
   - Skip `node_modules/`, `dist/`, and `build/` directories

3. Format the files:
   - Use the Bash tool with `npx prettier --write <files>` to format
   - Show a summary of what changed

4. Report results:
   - List files that were modified
   - Show before/after diff for significant changes
   - Suggest adding a format script to `package.json` if one doesn't exist

## Example Usage

```
Format all TypeScript files in src/
```

```
Format the current file
```
