---
name: doc-generator
description: "Generate documentation from code comments and structure"
allowed-tools: Read, Write, Edit, Glob, Grep
disable-model-invocation: true
---

# Documentation Generator

Generate project documentation from source code.

## Instructions

1. Analyze the project structure:
   - Use Glob to find all source files
   - Use Read to examine entry points and key modules
   - Identify exported functions, classes, and types

2. Extract documentation:
   - Read JSDoc/TSDoc comments from source files
   - Identify function signatures and parameter types
   - Note any existing README or docs

3. Generate documentation:
   - Create or update API reference sections
   - Include usage examples from doc comments
   - Organize by module/file structure

4. Output:
   - Write documentation in markdown format
   - Place in the project's `docs/` directory or update README.md
   - Include a table of contents for larger projects

## Supported Languages

- TypeScript / JavaScript (JSDoc, TSDoc)
- Python (docstrings)
- Go (godoc comments)

## Example

```
Generate docs for all exported functions in src/
```
