import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const UI_FILES = [
  'src/features/auth/AuthScreen.tsx',
  'src/features/chat/ChatSidebar.tsx',
  'src/features/chat/ChatThread.tsx',
  'src/features/security-drawer/SecurityDrawer.tsx',
  'src/features/settings-menu/SettingsDrawer.tsx',
  'src/features/shared/helpers.ts',
];

const FORBIDDEN_UI_TERMS = [
  'HKDF',
  'AAD',
  'Poly1305',
  'ChaCha20',
  'XChaCha20',
  'Ed25519',
  'X25519',
  'TOFU',
  'OPK',
  'Prekey',
  'IndexedDB',
  'Zero-Knowledge',
  'Verify-before-Decrypt',
  'Safety Number',
  'SEC-0',
  'ERR_',
];

/** Extracts visible JSX text & string literals (excluding className, imports, and TS expressions). */
function extractQuotedStringsAndJsxText(source: string): string {
  const withoutImports = source.replace(/^import .*$/gm, '');
  const matches = withoutImports.match(/'[^'\n]+'|"[^"\n]+"|>[^<>{}\n]+</g) ?? [];
  return matches
    .filter((token) => !token.includes('ECC-') && !token.includes('/api/'))
    .join('\n');
}

describe('UI Defense Vocabulary & Parentheses Guard (AGENTS.md §5)', () => {
  it('excludes forbidden internal cryptographic jargon from all visible UI copy', () => {
    for (const relPath of UI_FILES) {
      const content = fs.readFileSync(path.resolve(process.cwd(), relPath), 'utf8');
      const visibleText = extractQuotedStringsAndJsxText(content);

      for (const term of FORBIDDEN_UI_TERMS) {
        expect(visibleText, `Forbidden term "${term}" leaked in ${relPath}`).not.toContain(term);
      }
    }
  });

  it('contains zero parenthetical technical explanations in user-visible JSX text', () => {
    for (const relPath of UI_FILES) {
      const content = fs.readFileSync(path.resolve(process.cwd(), relPath), 'utf8');
      const jsxTextNodes = content.match(/>[^<>{}\n]+</g) ?? [];
      for (const node of jsxTextNodes) {
        expect(node, `Unexpected parentheses in JSX text in ${relPath}: ${node}`).not.toMatch(
          /[()]/,
        );
      }
    }
  });
});
