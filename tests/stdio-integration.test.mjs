import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)));
const BIN_PATH = join(ROOT_DIR, 'bin/storefront-cro-mcp.mjs');

function openStdioSession() {
  const child = spawn(process.execPath, [BIN_PATH], {
    cwd: ROOT_DIR,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  let buf = '';
  let nextId = 1;
  const pending = new Map();
  let stderr = '';

  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && pending.has(msg.id)) {
        const entry = pending.get(msg.id);
        clearTimeout(entry.timer);
        pending.delete(msg.id);
        entry.resolve(msg);
      }
    }
  });
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });

  function request(method, params = {}) {
    const id = nextId++;
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n';
    return new Promise((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        rejectPromise(new Error(`Timeout waiting for ${method}; stderr=${stderr}`));
      }, 10_000);
      pending.set(id, { resolve: resolvePromise, reject: rejectPromise, timer });
      child.stdin.write(payload);
    });
  }

  function notify(method, params = {}) {
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  async function close() {
    child.stdin.end();
    await new Promise((r) => child.once('close', r));
  }

  return { request, notify, close };
}

test('CLI: --version and --help exit 0 and reference canonical gmv.dev URL', () => {
  const ver = spawnSync(process.execPath, [BIN_PATH, '--version'], { encoding: 'utf8' });
  assert.equal(ver.status, 0);
  assert.match(ver.stdout.trim(), /^gmv-storefront-cro-mcp v\d+\.\d+\.\d+$/);

  const help = spawnSync(process.execPath, [BIN_PATH, '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.ok(help.stdout.includes('https://gmv.dev/tools/gmv-storefront-cro-mcp'));
  assert.ok(help.stdout.includes('audit_shopify_liquid'));
  assert.ok(help.stdout.includes('audit_pdp_cro_html'));
  assert.ok(help.stdout.includes('audit_klaviyo_email_html'));
  assert.ok(help.stdout.includes('audit_robots_sitemap_seo'));
  assert.ok(help.stdout.includes('audit_store_policies_trust'));
  assert.ok(help.stdout.includes('audit_utm_pii_links'));

  const badArg = spawnSync(process.execPath, [BIN_PATH, '--unknown-flag'], { encoding: 'utf8' });
  assert.equal(badArg.status, 2);
});

test('MCP stdio round-trip: initialize, tools/list annotations, dual text+structuredContent, and clean isError responses', async () => {
  const session = openStdioSession();
  try {
    const init = await session.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'stdio-test-client', version: '1.0.0' },
    });
    assert.equal(init.error, undefined);
    assert.equal(init.result.serverInfo.name, 'gmv-storefront-cro-mcp');
    assert.equal(init.result.serverInfo.version, '1.0.0');
    session.notify('notifications/initialized', {});

    const list = await session.request('tools/list', {});
    assert.equal(list.error, undefined);
    const tools = list.result.tools;
    assert.equal(tools.length, 6);
    assert.deepEqual(
      tools.map((t) => t.name),
      [
        'audit_shopify_liquid',
        'audit_pdp_cro_html',
        'audit_klaviyo_email_html',
        'audit_robots_sitemap_seo',
        'audit_store_policies_trust',
        'audit_utm_pii_links',
      ],
    );

    for (const tool of tools) {
      assert.equal(tool.annotations?.readOnlyHint, true, `${tool.name} readOnlyHint`);
      assert.equal(tool.annotations?.destructiveHint, false, `${tool.name} destructiveHint`);
      assert.equal(tool.annotations?.idempotentHint, true, `${tool.name} idempotentHint`);
      assert.equal(tool.annotations?.openWorldHint, false, `${tool.name} openWorldHint`);
    }

    // Happy-path round-trip
    const okCall = await session.request('tools/call', {
      name: 'audit_klaviyo_email_html',
      arguments: {
        html: '<html><head><meta name="color-scheme" content="light dark"><style>@media (prefers-color-scheme: dark){body{background:#000}}</style></head><body><p>Welcome to Lumina Botanicals! Enjoy free 2-day shipping on all orders over $50 today.</p>{% unsubscribe %}</body></html>',
        subjectLine: 'Welcome to Lumina Botanicals',
      },
    });
    assert.equal(okCall.error, undefined);
    assert.equal(Boolean(okCall.result.isError), false);
    assert.equal(okCall.result.content[0].type, 'text');
    assert.ok(okCall.result.content[0].text.includes('Klaviyo'));
    assert.equal(okCall.result.structuredContent.gmailClipRisk, 'safe');
    assert.equal(okCall.result.structuredContent.clipThresholdBytes, 104_448);

    // Invalid domain input: empty robots/sitemap returns clean isError: true
    const emptySeo = await session.request('tools/call', {
      name: 'audit_robots_sitemap_seo',
      arguments: {},
    });
    assert.equal(emptySeo.error, undefined);
    assert.equal(emptySeo.result.isError, true);
    assert.equal(emptySeo.result.structuredContent.error.code, 'EMPTY_INPUT');

    // Malformed XML returns clean isError: true without crashing server
    const badXml = await session.request('tools/call', {
      name: 'audit_robots_sitemap_seo',
      arguments: { sitemapXml: '<urlset><url><loc>https://brand.com</url></urlset>' },
    });
    assert.equal(badXml.error, undefined);
    assert.equal(badXml.result.isError, true);
    assert.equal(badXml.result.structuredContent.error.code, 'MALFORMED_SITEMAP_XML');

    // Server remains healthy after error calls
    const followUp = await session.request('tools/call', {
      name: 'audit_utm_pii_links',
      arguments: {
        urls: ['https://brand.com/products/kit?utm_source=google&utm_medium=cpc&utm_campaign=brand_exact'],
      },
    });
    assert.equal(followUp.error, undefined);
    assert.equal(Boolean(followUp.result.isError), false);
    assert.equal(followUp.result.structuredContent.channelBreakdown['Paid Search'], 1);
  } finally {
    await session.close();
  }
});
