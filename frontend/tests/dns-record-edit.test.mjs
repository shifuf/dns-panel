import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import ts from 'typescript';
import * as vue from 'vue';
import { parse, compileScript, compileTemplate } from '@vue/compiler-sfc';

const require = createRequire(import.meta.url);

function execute(source, dependencies = {}) {
  const code = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const module = { exports: {} };
  new Function('require', 'module', 'exports', code)(
    name => Object.hasOwn(dependencies, name) ? dependencies[name] : require(name),
    module, module.exports,
  );
  return module.exports;
}

function loadForm(t, initialRecord, mode = 'edit', overrides = {}) {
  const filename = 'QuickAddForm.vue';
  const source = readFileSync(new URL('../src/components/QuickAddForm/QuickAddForm.vue', import.meta.url), 'utf8');
  const { descriptor } = parse(source, { filename });
  const script = compileScript(descriptor, { id: 'dns-record-edit' });
  const template = compileTemplate({
    source: descriptor.template.content, filename, id: 'dns-record-edit',
    compilerOptions: { bindingMetadata: script.bindings },
  });
  assert.deepEqual(template.errors, []);
  const notifications = [];
  const component = execute(script.content, {
    'naive-ui': { ...require('naive-ui'), useMessage: () => ({ warning: text => notifications.push(text) }) },
    '@/stores/provider': { useProviderStore: () => ({
      selectedProvider: 'cloudflare',
      currentCapabilities: { recordTypes: ['A', 'AAAA', 'CNAME', 'MX', 'TXT'] },
    }) },
    '@/utils/validators': execute(readFileSync(new URL('../src/utils/validators.ts', import.meta.url), 'utf8')),
    '@/utils/constants': execute(readFileSync(new URL('../src/utils/constants.ts', import.meta.url), 'utf8')),
    '@/services/accelerations': {},
    '@/services/ssl': {},
  }).default;
  const render = execute(template.code).render;
  const props = vue.reactive({ show: true, mode, initialRecord, zoneName: 'example.com', ...overrides });
  const events = [];
  const scope = vue.effectScope();
  const setup = scope.run(() => component.setup(props, {
    expose() {}, emit: (name, payload) => events.push({ name, payload }),
  }));
  t.after(() => scope.stop());
  const bindings = vue.proxyRefs(setup);
  return {
    props, bindings, events,
    render: () => render({}, [], props, bindings, {}, {}),
  };
}

function findNode(node, predicate) {
  if (!node || typeof node !== 'object') return null;
  if (predicate(node)) return node;
  const children = Array.isArray(node) ? node
    : Array.isArray(node.children) ? node.children
      : node.children?.default ? node.children.default() : [];
  for (const child of children) {
    const match = findNode(child, predicate);
    if (match) return match;
  }
  return null;
}

const record = {
  id: 'record-123', type: 'A', name: 'www.example.com', content: '192.0.2.10',
  ttl: 600, proxied: false, priority: 10,
};

test('editing an existing DNS record allows selecting and submitting another type', t => {
  const form = loadForm(t, record);
  const select = findNode(form.render(), node =>
    node.type?.name === 'Select' && node.props?.value === 'A');
  assert.ok(select, 'The record type selector must be rendered');
  assert.notEqual(select.props.disabled, true, 'Existing records must allow selecting a new type');
  assert.deepEqual(select.props.options.map(option => option.value), ['A', 'AAAA', 'CNAME', 'MX', 'TXT']);

  select.props['onUpdate:value']('CNAME');
  form.bindings.form.content = 'origin.example.com';
  form.bindings.handleSubmit();
  assert.equal(form.events.length, 1);
  assert.deepEqual(form.events[0], {
    name: 'submit', payload: {
      recordId: 'record-123', type: 'CNAME', name: 'www.example.com',
      content: 'origin.example.com', ttl: 600, dnsChanged: true, proxied: false,
    },
  });
});

test('changing the record type validates the existing value against the new type', t => {
  const form = loadForm(t, record);
  const select = findNode(form.render(), node =>
    node.type?.name === 'Select' && node.props?.value === 'A');
  select.props['onUpdate:value']('AAAA');
  form.bindings.handleSubmit();
  assert.equal(form.events.length, 0);
  assert.equal(form.bindings.validationError, '请输入有效的 IPv6 地址');
  form.bindings.form.content = '2001:db8::10';
  form.bindings.handleSubmit();
  assert.equal(form.events[0].payload.type, 'AAAA');
  assert.equal(form.events[0].payload.content, '2001:db8::10');
});

test('reopening a saved record still allows changing its type again', async t => {
  const form = loadForm(t, record);
  form.props.show = false;
  await vue.nextTick();
  form.props.initialRecord = { ...record, type: 'CNAME', content: 'origin.example.com' };
  form.props.show = true;
  await vue.nextTick();
  const select = findNode(form.render(), node =>
    node.type?.name === 'Select' && node.props?.value === 'CNAME');
  assert.ok(select);
  assert.notEqual(select.props.disabled, true);
  select.props['onUpdate:value']('MX');
  form.bindings.handleSubmit();
  assert.equal(form.events[0].payload.recordId, 'record-123');
  assert.equal(form.events[0].payload.type, 'MX');
  assert.equal(form.events[0].payload.priority, 10);
  assert.equal(form.events[0].payload.dnsChanged, true);
});

test('missing acceleration metadata still submits the manually entered origin when restoring', async t => {
  const currentRecord = { ...record, type: 'CNAME', content: 'www.example.eo.dnse2.com' };
  const form = loadForm(t, currentRecord, 'edit', { needsRestoreInput: true });
  assert.equal(form.bindings.needsRestoreForm, true);
  form.bindings.restoreForm.type = 'A';
  form.bindings.restoreForm.value = '192.0.2.10';
  form.bindings.handleSubmit();
  assert.deepEqual(form.events[0]?.payload.acceleration, {
    enabled: false, restoreRecord: { type: 'A', value: '192.0.2.10', ttl: 600 },
  });

  form.props.show = false;
  await vue.nextTick();
  form.props.show = true;
  await vue.nextTick();
  form.bindings.restoreForm.type = 'AAAA';
  form.bindings.restoreForm.value = '2001:db8::10';
  form.bindings.handleSubmit();
  assert.deepEqual(form.events[1]?.payload.acceleration, {
    enabled: false, restoreRecord: { type: 'AAAA', value: '2001:db8::10', ttl: 600 },
  });
});
