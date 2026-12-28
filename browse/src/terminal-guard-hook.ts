// Claude Code command hook. The command line carries only a private socket path.
// Never echo untrusted stdin, hook payloads or scanner diagnostics.
try {
  const bytes = await Bun.stdin.bytes();
  if (bytes.length > 8 * 1024 * 1024) throw Error();
  const result = await fetch('http://localhost/check', {
    unix: process.argv[2], method: 'POST', body: bytes,
    signal: AbortSignal.timeout(9000), redirect: 'error',
  });
  if (!result.ok) throw Error();
  const reply = await result.json();
  if (!reply || typeof reply !== 'object' || Array.isArray(reply)) throw Error();
  console.log(JSON.stringify(reply));
} catch {
  console.error('Terminal security check unavailable. Action blocked.');
  process.exitCode = 2;
}
