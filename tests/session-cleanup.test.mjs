import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";

test("the server survives the cleanup tick and deletes only expired sessions", { timeout: 50000 }, async () => {
  const listener = createServer().listen(0, "127.0.0.1");
  await once(listener, "listening");
  const { port } = listener.address();
  await new Promise((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
  const data = await mkdtemp(join(tmpdir(), "vault-cleanup-"));
  const origin = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ["server/index.mjs"], {
    env: {
      DEMO_MODE: "true",
      NODE_ENV: "test",
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      PORT: String(port),
      APP_ORIGIN: origin,
      DATA_DIRECTORY: data,
    },
    stdio: ["ignore", "ignore", "pipe"],
  });
  const closed = once(child, "close");
  let stderr = "";
  child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
  let db;
  try {
    const health = () => fetch(`${origin}/health`, { signal: AbortSignal.timeout(1000) });
    const startupDeadline = Date.now() + 10000;
    for (;;) {
      assert.equal(child.exitCode, null, stderr);
      const response = await health().catch(() => null);
      if (response) {
        assert.equal(response.status, 200);
        await response.arrayBuffer();
        break;
      }
      assert.ok(Date.now() < startupDeadline, `Server did not start: ${stderr}`);
      await delay(100);
    }

    db = new DatabaseSync(join(data, "portal.sqlite"));
    const insert = db.prepare("INSERT INTO sessions (hash, user, expires, csrf) VALUES (?, ?, ?, ?)");
    insert.run("expired", "synthetic", Date.now() - 1000, "test");
    insert.run("active", "synthetic", Date.now() + 120000, "test");
    const expired = db.prepare("SELECT 1 FROM sessions WHERE hash = 'expired'");
    const cleanupDeadline = Date.now() + 35000;
    while (expired.get()) {
      assert.equal(child.exitCode, null, stderr);
      assert.ok(Date.now() < cleanupDeadline, "Expired session survived the cleanup interval");
      await delay(200);
    }

    const response = await health();
    assert.equal(response.status, 200);
    assert.equal((await response.json()).ok, true);
    assert.ok(db.prepare("SELECT 1 FROM sessions WHERE hash = 'active'").get());
  } finally {
    db?.close();
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await closed;
    await rm(data, { recursive: true, force: true });
  }
});
