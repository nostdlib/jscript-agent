// The identity header contract: every X-* value the agent sets must be pure ASCII on the
// wire. WinHTTP converts a non-ASCII header value through the host's ANSI code page and
// Kestrel refuses any header value that is not valid UTF-8 with a 400 - a Cyrillic
// username or computer name never reached the C2. Runs the real runAgent() under a WSH
// shim (node:test) and captures what the transport was asked to send.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const agentSource = fs.readFileSync(path.join(__dirname, '..', 'src', 'jscript-agent.js'), 'utf8');

// One run of runAgent() with the given env; returns the [name, value] pairs set on the
// beacon transports. The transport's send() throws so the synchronous WSH loop ends at once.
function captureHeaders(env) {
  const headers = [];
  const progIds = {
    'WScript.Shell': () => ({
      ExpandEnvironmentStrings: (s) => {
        const name = s.replace(/^%|%$/g, '');
        return Object.prototype.hasOwnProperty.call(env, name) ? env[name] : s;
      },
      RegRead: (key) => {
        if (/\\Cryptography\\MachineGuid$/i.test(key)) return 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE';
        throw new Error('no registry');
      },
      Environment: () => ({})
    }),
    'WinHttp.WinHttpRequest.5.1': () => ({
      open: () => {},
      setRequestHeader: (n, v) => headers.push([n, v]),
      setProxy: () => {},
      setTimeouts: () => {},
      send: () => { throw new Error('stop: headers captured'); },
      status: 0
    }),
    'Scriptlet.TypeLib': () => ({ GUID: '{11111111-2222-3333-4444-555555555555}' }),
    'WbemScripting.SWbemLocator': () => ({
      ConnectServer: () => ({
        ExecQuery: (q) => /Win32_OperatingSystem/.test(q) ? [{ Version: '10.0.19045', BuildNumber: '19045' }]
          : /Win32_Processor/.test(q) ? [{ Architecture: 9 }] : []
      })
    }),
    'ADODB.Stream': () => ({ Type: 0, Charset: '', Position: 0, Open() {}, WriteText() {}, Read: () => ({}) })
  };
  const context = {
    WScript: { Echo() {}, Sleep() {}, Quit() {} },
    // JScript's COM collection iterator over the mock's plain arrays.
    Enumerator: function (items) {
      let i = 0;
      return { atEnd: () => i >= items.length, moveNext: () => { i++; }, item: () => items[i] };
    },
    ActiveXObject: function (id) {
      const make = progIds[id];
      if (!make) throw new Error('no ' + id);
      return make();
    }
  };
  vm.createContext(context);
  vm.runInContext(agentSource, context);
  assert.equal(vm.runInContext('runAgent()', context), 'fail');
  return headers;
}

// The log ships and the beacon each set the whole identity set: one distinct value per name.
const header = (headers, name) => {
  const values = [...new Set(headers.filter((h) => h[0] === name).map((h) => h[1]))];
  assert.ok(values.length > 0, name + ' is sent');
  assert.equal(values.length, 1, 'one distinct ' + name + ' value');
  return values[0];
};

const cyrillic = 'Иван';           // Ivan, in Russian
const baseEnv = { H_URL: 'http://127.0.0.1:1/', PROCESSOR_ARCHITECTURE: 'AMD64', USERNAME: 'Ivan', COMPUTERNAME: 'DESKTOP-1' };

test('every value the agent sets is ASCII, a Cyrillic username and computer name included', () => {
  const headers = captureHeaders({ ...baseEnv, USERNAME: cyrillic, COMPUTERNAME: 'КОМП' });
  assert.ok(headers.length >= 8, 'the identity set was actually set');
  for (const [name, value] of headers) assert.match(value, /^[\x00-\x7f]*$/, name + ' must be ASCII');
});

test('non-ASCII values ride as encodeURIComponent output: %XX UTF-8, uppercase hex', () => {
  const headers = captureHeaders({ ...baseEnv, USERNAME: cyrillic, COMPUTERNAME: 'КОМП' });
  assert.equal(header(headers, 'X-User-Id'), '%D0%98%D0%B2%D0%B0%D0%BD');
  assert.equal(header(headers, 'X-Device-Name'), '%D0%9A%D0%9E%D0%9C%D0%9F');
});

test('every value reads back verbatim under the standard percent-decode', () => {
  for (const name of [cyrillic, '100% Ivan', 'é', '日本語', 'A\u{1F600}B']) {
    const headers = captureHeaders({ ...baseEnv, USERNAME: name, COMPUTERNAME: 'DESKTOP-1' });
    assert.equal(decodeURIComponent(header(headers, 'X-User-Id')), name);
  }
});

test('ASCII values without reserved characters ride verbatim', () => {
  const headers = captureHeaders(baseEnv);
  assert.equal(header(headers, 'X-User-Id'), 'Ivan');
  assert.equal(header(headers, 'X-Device-Name'), 'DESKTOP-1');
  assert.equal(header(headers, 'X-Api-Version'), '1');
  assert.equal(header(headers, 'X-Platform'), 'Windows');
  assert.equal(header(headers, 'X-Client-Id'), '1');
  assert.equal(header(headers, 'X-Client-Features'), '0800000000000000');
  assert.equal(header(headers, 'X-Device-Id'), 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee');
  assert.equal(header(headers, 'X-Session-Id'), '11111111-2222-3333-4444-555555555555');
  assert.equal(header(headers, 'X-Device-Arch'), 'x86_64');
  assert.equal(header(headers, 'X-App-Arch'), 'x86_64');
  assert.equal(header(headers, 'X-OS-Version'), '10.0.19045');
  assert.equal(header(headers, 'X-OS-Build'), '19045');
});

test('an unencodable value (a lone surrogate) is omitted, never sent mangled', () => {
  const headers = captureHeaders({ ...baseEnv, USERNAME: 'a\uD800b' });
  assert.equal(headers.filter((h) => h[0] === 'X-User-Id').length, 0);
});
