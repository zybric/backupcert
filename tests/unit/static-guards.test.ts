import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const SRC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../src');

async function readSourceFiles(): Promise<Array<{ name: string; filePath: string; sourceFile: ts.SourceFile }>> {
  const entries = await fsp.readdir(SRC_DIR);
  const tsFiles = entries.filter((f) => f.endsWith('.ts')).sort();
  return Promise.all(
    tsFiles.map(async (name) => {
      const filePath = path.join(SRC_DIR, name);
      const text = await fsp.readFile(filePath, 'utf8');
      const sourceFile = ts.createSourceFile(filePath, text, ts.ScriptTarget.Latest, true);
      return { name, filePath, sourceFile };
    }),
  );
}

describe('static security guards (BC-FZ-04 Map/Set dictionary discipline)', () => {
  it('forbids plain-object Record/index-signature lookup tables and enforces Map/Set usage across src/', async () => {
    const files = await readSourceFiles();
    expect(files.length).toBeGreaterThan(0);

    const violations: string[] = [];

    for (const { name, sourceFile } of files) {
      const visit = (node: ts.Node): void => {
        // 1. Flag any variable initialized to an object literal whose type is Record<string, ...>
        //    or has an index signature `{ [key: string]: ... }` (must use Map instead).
        if (ts.isVariableDeclaration(node) && node.initializer && ts.isObjectLiteralExpression(node.initializer)) {
          if (node.type) {
            const typeText = node.type.getText(sourceFile);
            if (/^Record<\s*string\b/.test(typeText) || /^\{\s*\[[^\]]+:\s*string\]/.test(typeText)) {
              const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
              violations.push(
                `${name}:${pos.line + 1}: plain-object dictionary "${node.name.getText(sourceFile)}" uses ${typeText}; use Map<string, ...> instead`,
              );
            }
          }
        }

        // 2. Flag `in` operator checks (vulnerable to Object.prototype keys like "constructor" / "toString").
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
