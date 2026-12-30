import { expect, test } from 'bun:test';
import { handleMetaCommand } from '../src/meta-commands';

test('stop acknowledges the request before shutdown exits the server', async () => {
  const events: string[] = [];
  const manager = { getActiveSession: () => ({}) } as Parameters<typeof handleMetaCommand>[2];
  const result = await handleMetaCommand('stop', [], manager, () => {
    events.push('shutdown');
  });
  events.push(result);
  await new Promise<void>(resolve => setImmediate(resolve));
  expect(events).toEqual(['Server stopped', 'shutdown']);
});
