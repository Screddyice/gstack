// Check terminal wiring alongside the executable leak and denial tests in sidebar-security.
import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
const source = (name: string) => readFileSync(import.meta.dir + '/../src/' + name + '.ts', 'utf8');
const agent = source('terminal-agent');
const guard = source('terminal-guard');

test('guard settings are installed before the terminal starts', () => {
  expect(agent).toMatch(/const guard = createTerminalGuard\(onLeak\);\s*try \{\s*const proc = .*spawn\(.*'--settings', guard.settings/);
});

test('only guarded output reaches the terminal', () => {
  expect(agent).toContain('const safe = guard.output(chunk)');
  expect(agent).toContain('if (safe.length) onData(safe)');
  expect(agent).not.toContain('onData(chunk)');
});

for (const [event, field] of Object.entries({
  UserPromptSubmit: 'prompt', PreToolUse: 'tool_input', PostToolUse: 'tool_response',
  PostToolUseFailure: 'error', Stop: 'last_assistant_message',
})) {
  test(event + ' has a guard hook and inspects its payload', () => {
    expect(guard.split('const events = ')[1].split(';')[0]).toContain("'" + event + "'");
    expect(guard).toContain('body.' + field);
  });
}

test('a session canary is injected and checked before any scan bypass', () => {
  expect(guard).toContain('const token = generateCanary()');
  expect(guard).toContain('injectCanary(guidance, token)');
  expect(guard).toMatch(/JSON.stringify\(body\).includes\(token\).*\s*leak\(\);\s*return deny\(event\);\s*\}\s*if \(event === 'Stop'/);
});

test('missing payloads and compromised sessions fail closed', () => {
  expect(guard).toContain('if (value == null) return deny(event)');
  expect(guard).toContain("if (result === 'block' || compromised) return deny(event)");
});
