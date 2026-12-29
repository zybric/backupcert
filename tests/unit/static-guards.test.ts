import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const SRC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../src');

async function readSourceFiles(
  dir = SRC_DIR,
  prefix = '',
): Promise<Array<{ name: string; filePath: string; sourceFile: ts.SourceFile }>> {
  const entries = await fsp.readdir(dir, { withFileTypes: true });
  const results: Array<{ name: string; filePath: string; sourceFile: ts.SourceFile }> = [];
  for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    const relName = prefix ? `${prefix}/${entry.name}` : entry.name;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const nested = await readSourceFiles(fullPath, relName);
      results.push(...nested);
    } else if (entry.isFile() && entry.name.endsWith('.ts')) {
      const text = await fsp.readFile(fullPath, 'utf8');
      const sourceFile = ts.createSourceFile(fullPath, text, ts.ScriptTarget.Latest, true);
      results.push({ name: relName, filePath: fullPath, sourceFile });
    }
  }
  return results;
}

describe('static security guards (BC-FZ-04 Map/Set dictionary discipline)', () => {
  it('forbids plain-object Record/index-signature/untyped lookup tables and enforces Map/Set usage recursively across src/', async () => {
    const files = await readSourceFiles();
    expect(files.length).toBeGreaterThan(0);

    const violations: string[] = [];

    for (const { name, sourceFile } of files) {
      const objectLiteralVars = new Set<string>();

      const collectObjectLiterals = (node: ts.Node): void => {
        if (
          ts.isVariableDeclaration(node) &&
          ts.isIdentifier(node.name) &&
          node.initializer &&
          ts.isObjectLiteralExpression(node.initializer)
        ) {
          objectLiteralVars.add(node.name.text);
        }
        ts.forEachChild(node, collectObjectLiterals);
      };
      collectObjectLiterals(sourceFile);

      const visit = (node: ts.Node): void => {
        // 1. Flag any variable initialized to an object literal whose type is Record<string, ...>,
        //    Readonly<Record<string, ...>>, or an index signature `{ [key: string]: ... }`.
        if (ts.isVariableDeclaration(node) && node.initializer && ts.isObjectLiteralExpression(node.initializer)) {
          if (node.type) {
            const typeText = node.type.getText(sourceFile).replace(/\s+/g, ' ');
            if (
              /^(?:Readonly<\s*)?Record<\s*string\b/.test(typeText) ||
              /^\{\s*(?:readonly\s+)?\[[^\]]+:\s*string\]/.test(typeText)
            ) {
              const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
              violations.push(
                `${name}:${pos.line + 1}: plain-object dictionary "${node.name.getText(sourceFile)}" uses ${typeText}; use Map<string, ...> instead`,
              );
            }
          }
        }

        // 2. Flag dynamic bracket indexing `obj[expr]` on plain object-literal variables.
        if (
          ts.isElementAccessExpression(node) &&
          ts.isIdentifier(node.expression) &&
          objectLiteralVars.has(node.expression.text) &&
          !ts.isStringLiteral(node.argumentExpression) &&
          !ts.isNumericLiteral(node.argumentExpression)
        ) {
          const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
          violations.push(
            `${name}:${pos.line + 1}: dynamic indexing "${node.getText(sourceFile)}" on plain object literal "${node.expression.text}"; use Map instead`,
          );
        }

        // 3. Flag `in` operator checks (vulnerable to Object.prototype keys like "constructor" / "toString").
        if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.InKeyword) {
          const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
          violations.push(
            `${name}:${pos.line + 1}: avoid "${node.getText(sourceFile)}" prototype-chain lookup; use Map.has() / Set.has() or Object.hasOwn()`,
          );
        }

        ts.forEachChild(node, visit);
      };

      visit(sourceFile);
    }

    expect(violations).toEqual([]);
  });

  it('verifies critical lookup tables remain Map or Set instances', async () => {
    const files = await readSourceFiles();
    const byName = new Map(files.map((f) => [f.name, f.sourceFile]));

    const expectedCollections: Array<{ file: string; identifier: string; ctor: 'Map' | 'Set' }> = [
      { file: 'renderers.ts', identifier: 'FRAMEWORK_DESCRIPTIONS', ctor: 'Map' },
      { file: 'args.ts', identifier: 'VALID_FORMATS', ctor: 'Set' },
      { file: 'assertions.ts', identifier: 'FALSY_SQL_VALUES', ctor: 'Set' },
      { file: 'crypto.ts', identifier: 'ALLOWED_ENVELOPE_KEYS', ctor: 'Set' },
      { file: 'crypto.ts', identifier: 'ALLOWED_SIGNATURE_KEYS', ctor: 'Set' },
      { file: 'verify.ts', identifier: 'DARWIN_SYSTEM_ROOT_SYMLINKS', ctor: 'Map' },
      { file: 'docker.ts', identifier: 'RESTORE_DIAGNOSTIC_HINTS', ctor: 'Map' },
    ];

    for (const { file, identifier, ctor } of expectedCollections) {
      const sf = byName.get(file);
      expect(sf, `missing ${file}`).toBeDefined();
      let found = false;
      const visit = (node: ts.Node): void => {
        if (
          ts.isVariableDeclaration(node) &&
          ts.isIdentifier(node.name) &&
          node.name.text === identifier &&
          node.initializer &&
          ts.isNewExpression(node.initializer) &&
          ts.isIdentifier(node.initializer.expression) &&
          node.initializer.expression.text === ctor
        ) {
          found = true;
        }
        ts.forEachChild(node, visit);
      };
      visit(sf!);
      expect(found, `${file} must declare ${identifier} as new ${ctor}(...)`).toBe(true);
    }
  });
});
