import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import ts from 'typescript';
import * as vue from 'vue';
import { parse } from '@vue/compiler-sfc';

function loadToggle(bindings) {
  const filename = '../src/pages/DomainDetailPage.vue';
  const source = parse(readFileSync(new URL(filename, import.meta.url), 'utf8')).descriptor.scriptSetup.content;
  const ast = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const declaration = ast.statements.find(node =>
    ts.isFunctionDeclaration(node) && node.name?.text === 'toggleAccelerationDomainEnabled');
  assert.ok(declaration);
  const code = ts.transpileModule(declaration.getText(ast), {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  return new Function(...Object.keys(bindings), `${code}\nreturn toggleAccelerationDomainEnabled;`)(...Object.values(bindings));
}

const accelerated = {
  id: 'dns-record-1', name: 'www.example.com', type: 'CNAME',
  content: 'www.example.eo.dnse2.com', ttl: 600,
  acceleration: {
    enabled: true, provider: 'edgeone', credentialId: 20, siteId: 'site-1',
    domainName: 'www.example.com', restorable: false,
  },
};
const original = { id: 'dns-record-1', name: 'www.example.com', type: 'A', content: '192.0.2.10', ttl: 600 };

function harness({ restore = async () => ({ data: { restored: true, record: original } }), pause = async () => ({}), refetch = async () => {} } = {}) {
  const calls = [];
  const notices = { success: [], warning: [], error: [] };
  const bindings = {
    zoneId: vue.ref('zone-1'), credentialId: vue.ref(10),
    accelerationDomainMap: vue.ref(new Map()), accelerationChangingRecordIds: vue.ref([]),
    accelerationDomainsQueryKey: vue.ref(['acceleration-domains', 20]),
    editingRecord: vue.ref(null), editorDefaultOpenAcceleration: vue.ref(false),
    editorNeedsRestoreInput: vue.ref(false), showAddDialog: vue.ref(false),
    normalizeHost: value => String(value || '').toLowerCase().replace(/\.+$/, ''),
    appendPendingId: (ids, id) => { ids.value.push(id); },
    removePendingId: (ids, id) => { ids.value = ids.value.filter(item => item !== id); },
    updateAccelerationDomainStatus: async (...args) => { calls.push(['pause', ...args]); return pause(...args); },
    setDNSRecordAcceleration: async (...args) => { calls.push(['restore', ...args]); return restore(...args); },
    replaceCachedRecord: record => calls.push(['cache', record]),
    queryClient: { invalidateQueries: async options => calls.push(['invalidate', options]) },
    refetchRecords: async () => { calls.push(['refetch']); return refetch(); },
    message: Object.fromEntries(Object.keys(notices).map(level => [level, text => notices[level].push(text)])),
  };
  return { bindings, calls, notices, toggle: loadToggle(bindings) };
}

test('pausing attempts DNS restoration even when the display record has no restorable flag', async () => {
  const app = harness();
  await app.toggle(accelerated, false);
  assert.deepEqual(app.calls.find(call => call[0] === 'restore'), ['restore', 'zone-1', 'dns-record-1', false, 10]);
  assert.deepEqual(app.calls.find(call => call[0] === 'cache'), ['cache', original]);
  assert.equal(app.notices.success.length, 1);
  assert.equal(app.notices.error.length, 0);
  assert.deepEqual(app.bindings.accelerationChangingRecordIds.value, []);
});

test('missing original snapshot opens the source input instead of reporting restored DNS', async () => {
  const { acceleration, ...currentRecord } = accelerated;
  const app = harness({ restore: async () => ({ data: { needsRestoreInput: true, restored: false, currentRecord } }) });
  await app.toggle(accelerated, false);
  assert.equal(app.bindings.showAddDialog.value, true);
  assert.equal(app.bindings.editorNeedsRestoreInput.value, true);
  assert.equal(app.bindings.editorDefaultOpenAcceleration.value, true);
  assert.deepEqual(app.bindings.editingRecord.value, currentRecord);
  assert.equal(app.notices.success.length, 0);
  assert.equal(app.notices.warning.length, 1);
  assert.ok(app.calls.some(call => call[0] === 'refetch'));
  assert.deepEqual(app.bindings.accelerationChangingRecordIds.value, []);
});

test('DNS restoration failures remain visible after the cloud acceleration is paused', async () => {
  const app = harness({ restore: async () => { throw new Error('DNS provider rejected the update'); } });
  await app.toggle({ ...accelerated, acceleration: { ...accelerated.acceleration, restorable: true } }, false);
  assert.equal(app.notices.success.length, 0);
  assert.equal(app.notices.error.length, 1);
  assert.match(app.notices.error[0], /DNS provider rejected the update/);
  assert.ok(app.calls.some(call => call[0] === 'refetch'));
  assert.deepEqual(app.bindings.accelerationChangingRecordIds.value, []);
});

test('an unconfirmed restoration response cannot report restored DNS', async () => {
  const app = harness({ restore: async () => ({ data: { restored: false, record: accelerated } }) });
  await app.toggle({ ...accelerated, acceleration: { ...accelerated.acceleration, restorable: true } }, false);
  assert.equal(app.notices.success.length, 0);
  assert.equal(app.notices.error.length, 1);
  assert.ok(!app.calls.some(call => call[0] === 'cache'));
});

test('a failed cloud pause does not attempt DNS restoration', async () => {
  const app = harness({ pause: async () => { throw new Error('EdgeOne unavailable'); } });
  await app.toggle(accelerated, false);
  assert.ok(!app.calls.some(call => call[0] === 'restore'));
  assert.equal(app.notices.success.length, 0);
  assert.match(app.notices.error[0], /EdgeOne unavailable/);
  assert.deepEqual(app.bindings.accelerationChangingRecordIds.value, []);
});

test('a record refresh failure releases the pending state and reports the stale view', async () => {
  const app = harness({ refetch: async () => { throw new Error('Refresh unavailable'); } });
  await app.toggle(accelerated, false);
  assert.deepEqual(app.calls.find(call => call[0] === 'cache'), ['cache', original]);
  assert.equal(app.notices.warning.length, 1);
  assert.match(app.notices.warning[0], /Refresh unavailable/);
  assert.deepEqual(app.bindings.accelerationChangingRecordIds.value, []);
});
