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
      { file: 'docker/restore.ts', identifier: 'RESTORE_DIAGNOSTIC_HINTS', ctor: 'Map' },
      { file: 'docker/process.ts', identifier: 'STRIPPED_DOCKER_ENV_VARS', ctor: 'Set' },
      { file: 'docker/url-redaction.ts', identifier: 'WEB_URI_SCHEMES', ctor: 'Set' },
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

const SANITIZER_FUNCTION_NAMES = new Set([
  'stripUnsafeControlAndBidi',
  'sanitizeScalarValue',
  'escapeHtml',
  'escapeMarkdownText',
  'formatMarkdownInlineCode',
  'formatMarkdownCodeBlock',
  'sanitizeJsonValue',
  'serializeSanitizedJson',
]);

function unwrapExpression(expr: ts.Expression): ts.Expression {
  let current = expr;
  while (true) {
    if (ts.isParenthesizedExpression(current)) {
      current = current.expression;
    } else if (ts.isAsExpression(current) || ts.isTypeAssertionExpression(current)) {
      current = current.expression;
    } else if (ts.isNonNullExpression(current)) {
      current = current.expression;
    } else if (ts.isSatisfiesExpression(current)) {
      current = current.expression;
    } else {
      return current;
    }
  }
}

function normalizeExprText(node: ts.Node, sourceFile: ts.SourceFile): string {
  return node.getText(sourceFile).replace(/\s+/g, '');
}

function isStringLiteralEqualTo(expr: ts.Expression, expected: string): boolean {
  const unwrapped = unwrapExpression(expr);
  return (
    (ts.isStringLiteral(unwrapped) || ts.isNoSubstitutionTemplateLiteral(unwrapped)) &&
    unwrapped.text === expected
  );
}

function parseTypeofStringCheck(
  condition: ts.Expression,
  sourceFile: ts.SourceFile,
): { targetText: string; isStringWhenTrue: boolean } | null {
  const unwrapped = unwrapExpression(condition);
  if (!ts.isBinaryExpression(unwrapped)) {
    return null;
  }
  const op = unwrapped.operatorToken.kind;
  let isStringWhenTrue: boolean;
  if (
    op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
    op === ts.SyntaxKind.EqualsEqualsToken
  ) {
    isStringWhenTrue = true;
  } else if (
    op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
    op === ts.SyntaxKind.ExclamationEqualsToken
  ) {
    isStringWhenTrue = false;
  } else {
    return null;
  }

  const left = unwrapExpression(unwrapped.left);
  const right = unwrapExpression(unwrapped.right);

  if (ts.isTypeOfExpression(left) && isStringLiteralEqualTo(right, 'string')) {
    return {
      targetText: normalizeExprText(unwrapExpression(left.expression), sourceFile),
      isStringWhenTrue,
    };
  }
  if (ts.isTypeOfExpression(right) && isStringLiteralEqualTo(left, 'string')) {
    return {
      targetText: normalizeExprText(unwrapExpression(right.expression), sourceFile),
      isStringWhenTrue,
    };
  }
  return null;
}

function isSanitizerCall(node: ts.Node): node is ts.CallExpression {
  if (!ts.isCallExpression(node)) {
    return false;
  }
  const callee = unwrapExpression(node.expression);
  if (ts.isIdentifier(callee)) {
    return SANITIZER_FUNCTION_NAMES.has(callee.text);
  }
  if (ts.isPropertyAccessExpression(callee)) {
    return SANITIZER_FUNCTION_NAMES.has(callee.name.text);
  }
  return false;
}

function subtreeReferencesTarget(
  node: ts.Node,
  targetText: string,
  sourceFile: ts.SourceFile,
): boolean {
  if (ts.isExpression(node) && normalizeExprText(unwrapExpression(node), sourceFile) === targetText) {
    return true;
  }
  let found = false;
  const visit = (child: ts.Node): void => {
    if (found) {
      return;
    }
    if (
      ts.isExpression(child) &&
      normalizeExprText(unwrapExpression(child), sourceFile) === targetText
    ) {
      found = true;
      return;
    }
    ts.forEachChild(child, visit);
  };
  ts.forEachChild(node, visit);
  return found;
}

function containsSanitizerCallOnTarget(
  node: ts.Node,
  targetText: string,
  sourceFile: ts.SourceFile,
): boolean {
  let found = false;
  const visit = (current: ts.Node): void => {
    if (found) {
      return;
    }
    if (
      isSanitizerCall(current) &&
      current.arguments.some((arg) => subtreeReferencesTarget(arg, targetText, sourceFile))
    ) {
      found = true;
      return;
    }
    ts.forEachChild(current, visit);
  };
  visit(node);
  return found;
}

function isStringLikeExpression(expr: ts.Expression): boolean {
  const unwrapped = unwrapExpression(expr);
  return (
    ts.isStringLiteral(unwrapped) ||
    ts.isNoSubstitutionTemplateLiteral(unwrapped) ||
    ts.isTemplateExpression(unwrapped)
  );
}

function findUnsanitizedCoercionInBranch(
  branch: ts.Node,
  targetText: string,
  sourceFile: ts.SourceFile,
): string | null {
  // Direct raw pass-through: `typeof x === 'string' ? stripUnsafeControlAndBidi(x) : x`
  if (
    ts.isExpression(branch) &&
    normalizeExprText(unwrapExpression(branch), sourceFile) === targetText
  ) {
    return `unsanitized non-string pass-through of "${targetText}"`;
  }

  let reason: string | null = null;
  const visit = (node: ts.Node): void => {
    if (reason !== null) {
      return;
    }
    // Anything already wrapped inside a sanitizer call is protected.
    if (isSanitizerCall(node)) {
      return;
    }
    // `typeof x` emits only a static JS type tag ("object", "number", etc.), never the value.
    if (ts.isTypeOfExpression(node)) {
      return;
    }

    if (ts.isCallExpression(node)) {
      const callee = unwrapExpression(node.expression);
      // String(x)
      if (
        ts.isIdentifier(callee) &&
        callee.text === 'String' &&
        node.arguments.some((arg) => subtreeReferencesTarget(arg, targetText, sourceFile))
      ) {
        reason = `unsanitized String(...) coercion of "${targetText}"`;
        return;
      }
      // x.toString() / x.valueOf()
      if (
        ts.isPropertyAccessExpression(callee) &&
        (callee.name.text === 'toString' || callee.name.text === 'valueOf') &&
        subtreeReferencesTarget(callee.expression, targetText, sourceFile)
      ) {
        reason = `unsanitized .${callee.name.text}() coercion of "${targetText}"`;
        return;
      }
      // JSON.stringify(x)
      if (
        ts.isPropertyAccessExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        callee.expression.text === 'JSON' &&
        callee.name.text === 'stringify' &&
        node.arguments.some((arg) => subtreeReferencesTarget(arg, targetText, sourceFile))
      ) {
        reason = `unsanitized JSON.stringify(...) coercion of "${targetText}"`;
        return;
      }
    }

    // Template literal interpolation `${x}`
    if (ts.isTemplateSpan(node) && subtreeReferencesTarget(node.expression, targetText, sourceFile)) {
      reason = `unsanitized template literal coercion of "${targetText}"`;
      return;
    }

    // String concatenation `'' + x` or `x + ''`
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.PlusToken &&
      ((isStringLikeExpression(node.left) && subtreeReferencesTarget(node.right, targetText, sourceFile)) ||
        (isStringLikeExpression(node.right) && subtreeReferencesTarget(node.left, targetText, sourceFile)))
    ) {
      reason = `unsanitized string concatenation coercion of "${targetText}"`;
      return;
    }

    ts.forEachChild(node, visit);
  };

  visit(branch);
  return reason;
}

function findNonStringSanitizerBypasses(
  sourceFile: ts.SourceFile,
  fileName: string,
): string[] {
  const violations: string[] = [];

  const visit = (node: ts.Node): void => {
    if (ts.isConditionalExpression(node)) {
      const check = parseTypeofStringCheck(node.condition, sourceFile);
      if (check) {
        const stringBranch = check.isStringWhenTrue ? node.whenTrue : node.whenFalse;
        const nonStringBranch = check.isStringWhenTrue ? node.whenFalse : node.whenTrue;
        if (containsSanitizerCallOnTarget(stringBranch, check.targetText, sourceFile)) {
          const bypass = findUnsanitizedCoercionInBranch(
            nonStringBranch,
            check.targetText,
            sourceFile,
          );
          if (bypass) {
            const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
            violations.push(
              `${fileName}:${pos.line + 1}: ${bypass} in "${node.getText(sourceFile).replace(/\s+/g, ' ')}"`,
            );
          }
        }
      }
    } else if (ts.isIfStatement(node) && node.elseStatement) {
      const check = parseTypeofStringCheck(node.expression, sourceFile);
      if (check) {
        const stringBranch = check.isStringWhenTrue ? node.thenStatement : node.elseStatement;
        const nonStringBranch = check.isStringWhenTrue ? node.elseStatement : node.thenStatement;
        if (containsSanitizerCallOnTarget(stringBranch, check.targetText, sourceFile)) {
          const bypass = findUnsanitizedCoercionInBranch(
            nonStringBranch,
            check.targetText,
            sourceFile,
          );
          if (bypass) {
            const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
            violations.push(
              `${fileName}:${pos.line + 1}: ${bypass} in if/else typeof-string guard`,
            );
          }
        }
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return violations;
}

describe('static security guards (BC PR #15 non-string sanitization bypass regression)', () => {
  it('forbids typeof-string ternaries or if/else branches that bypass stripUnsafeControlAndBidi on non-strings across src/', async () => {
    const files = await readSourceFiles();
    expect(files.length).toBeGreaterThan(0);

    const violations: string[] = [];
    for (const { name, sourceFile } of files) {
      violations.push(...findNonStringSanitizerBypasses(sourceFile, name));
    }

    expect(violations).toEqual([]);
  });

  it('detects direct, inverse, nested, template, method, pass-through, and if/else bypass anti-patterns while allowing safe patterns', () => {
    const forbiddenSnippets: Array<[string, string]> = [
      [
        'direct String(x) ternary',
        `const out = typeof x === 'string' ? stripUnsafeControlAndBidi(x) : String(x);`,
      ],
      [
        'yoda String(x) ternary',
        `const out = 'string' === typeof x ? stripUnsafeControlAndBidi(x) : String(x);`,
      ],
      [
        'inverse !== String(x) ternary',
        `const out = typeof x !== 'string' ? String(x) : stripUnsafeControlAndBidi(x);`,
      ],
      [
        'yoda inverse !== String(x) ternary',
        `const out = 'string' !== typeof x ? String(x) : stripUnsafeControlAndBidi(x);`,
      ],
      [
        'raw non-string pass-through ternary',
        `const out = typeof a.actual === 'string' ? stripUnsafeControlAndBidi(a.actual) : a.actual;`,
      ],
      [
        'template literal coercion ternary',
        'const out = typeof x === "string" ? stripUnsafeControlAndBidi(x) : `${x}`;',
      ],
      [
        'toString() coercion ternary',
        `const out = typeof x === 'string' ? stripUnsafeControlAndBidi(x) : x.toString();`,
      ],
      [
        'string concatenation coercion ternary',
        `const out = typeof x === 'string' ? stripUnsafeControlAndBidi(x) : '' + x;`,
      ],
      [
        'JSON.stringify coercion ternary',
        `const out = typeof x === 'string' ? stripUnsafeControlAndBidi(x) : JSON.stringify(x);`,
      ],
      [
        'nested ternary with String(x) fallback',
        'const out = typeof v === "string" ? `"${stripUnsafeControlAndBidi(v)}"` : v === null ? "null" : String(v);',
      ],
      [
        'if/else typeof-string bypass',
        `let out = ''; if (typeof x === 'string') { out = stripUnsafeControlAndBidi(x); } else { out = String(x); }`,
      ],
    ];

    for (const [label, code] of forbiddenSnippets) {
      const sf = ts.createSourceFile('synthetic-bad.ts', code, ts.ScriptTarget.Latest, true);
      const found = findNonStringSanitizerBypasses(sf, 'synthetic-bad.ts');
      expect(found.length, `expected guard to flag: ${label}`).toBeGreaterThan(0);
    }

    const allowedSnippets: Array<[string, string]> = [
      ['unconditional sanitizer call', `const out = stripUnsafeControlAndBidi(x);`],
      ['null fallback', `const out = typeof x === 'string' ? stripUnsafeControlAndBidi(x) : null;`],
      ['empty string fallback', `const out = typeof x === 'string' ? sanitizeScalarValue(x) : '';`],
      [
        'typeof tag fallback',
        'const out = typeof v === "string" ? `"${stripUnsafeControlAndBidi(v)}"` : v === null ? "null" : typeof v;',
      ],
      [
        'sanitized String(x) fallback',
        `const out = typeof x === 'string' ? stripUnsafeControlAndBidi(x) : stripUnsafeControlAndBidi(String(x));`,
      ],
      [
        'numeric/null guard with sanitizer fallback',
        `const out = a.actual === null || typeof a.actual === 'number' ? a.actual : stripUnsafeControlAndBidi(a.actual);`,
      ],
    ];

    for (const [label, code] of allowedSnippets) {
      const sf = ts.createSourceFile('synthetic-ok.ts', code, ts.ScriptTarget.Latest, true);
      const found = findNonStringSanitizerBypasses(sf, 'synthetic-ok.ts');
      expect(found, `expected guard to allow: ${label}`).toEqual([]);
    }
  });
});
