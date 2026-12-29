// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Even Seal Productions
// scripts/hooks/secret-scan.sh, the pre-commit secret scan: GitGuardian, and gitleaks while GitGuardian's quota is
// used up. Each test runs the real script with stand-in ggshield and gitleaks on PATH that record how they were called.
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const script = fileURLToPath(new URL('../scripts/hooks/secret-scan.sh', import.meta.url));
const GITLEAKS = 'gitleaks git --pre-commit --staged --redact --verbose --no-banner .';
const GGSHIELD = 'ggshield secret scan pre-commit';
let bin: string;

function tool(name: string, body: string): void {
  const path = join(bin, name);
  writeFileSync(path, `#!/bin/sh\necho "${name} $*" >> "${join(bin, 'calls')}"\n${body}\n`);
  chmodSync(path, 0o755);
}
const ggshield = (quota: string, scan = 0): void =>
  tool('ggshield', `[ "$1" = quota ] && printf '${quota}'\n[ "$1" = secret ] && exit ${String(scan)}\nexit 0`);
const left = (n: number): string => `{"count": 1, "limit": 10000, "remaining": ${String(n)}, "since": "2026-10-13"}`;
// Only our stand-ins and the shell's basics: never a real scanner on this machine.
const run = () => spawnSync('/bin/sh', [script], { encoding: 'utf8', env: { PATH: `${bin}:/usr/bin:/bin` } });
const calls = (): string[] => {
  const file = join(bin, 'calls');
  return existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : [];
};

beforeEach(() => {
  bin = mkdtempSync(join(tmpdir(), 'secret-scan-'));
});
afterEach(() => {
  rmSync(bin, { recursive: true, force: true });
});

describe('the pre-commit secret scan', () => {
  it.each([9000, 10])('uses GitGuardian while it has scans left (%i)', (n) => {
    ggshield(left(n));
    tool('gitleaks', 'exit 0');
    expect(run().status).toBe(0);
    expect(calls()).toEqual(['ggshield api-status', 'ggshield quota --json', GGSHIELD]);
  });

  it('stays with GitGuardian when the quota cannot be read', () => {
    ggshield('');
    tool('gitleaks', 'exit 0');
    expect(run().status).toBe(0);
    expect(calls()).toContain(GGSHIELD);
  });

  it('fails the commit when GitGuardian finds a secret', () => {
    ggshield(left(9000), 1);
    expect(run().status).toBe(1);
  });

  it.each([
    ['one line', left(0)],
    ['several lines', '{\\n  "count": 1,\\n  "remaining": 0\\n}\\n'],
  ])('switches to gitleaks, not to no scan, once the quota is used up (JSON on %s)', (_, quota) => {
    ggshield(quota);
    tool('gitleaks', 'exit 0');
    const result = run();
    expect(result.status).toBe(0);
    expect(result.stderr).toContain('scanning with gitleaks');
    expect(calls()).toEqual(['ggshield api-status', 'ggshield quota --json', GITLEAKS]);
  });

  it('fails the commit when gitleaks finds a secret', () => {
    ggshield(left(0));
    tool('gitleaks', 'exit 1');
    expect(run().status).toBe(1);
  });

  it('blocks the commit when the quota is used up and gitleaks is not installed', () => {
    ggshield(left(0));
    const result = run();
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('brew install gitleaks');
  });

  it('blocks the commit without ggshield, or when ggshield is not signed in', () => {
    const none = run();
    expect(none.status).toBe(1);
    expect(none.stderr).toContain('brew install ggshield');
    tool('ggshield', 'exit 3');
    const signedOut = run();
    expect(signedOut.status).toBe(1);
    expect(signedOut.stderr).toContain('ggshield auth login');
  });
});
