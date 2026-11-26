// Run against an isolated demo database, with Chrome's debug port 9227 open.
// Requires Node 22+; no browser automation dependencies are installed.
const baseUrl = process.env.SMOKE_URL || 'http://127.0.0.1:5057';
const targets = await (await fetch('http://127.0.0.1:9227/json')).json();
const ws = new WebSocket(targets[0].webSocketDebuggerUrl);
await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
let id = 0;
const pending = new Map();
const errors = [];
ws.onmessage = (event) => {
  const message = JSON.parse(event.data);
  if (message.id) {
    const promise = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) promise.reject(message.error);
    else promise.resolve(message.result);
  }
  if (message.method === 'Runtime.exceptionThrown') errors.push(message.params.exceptionDetails.text);
};
function command(method, params = {}) {
  return new Promise((resolve, reject) => {
    const next = ++id;
    pending.set(next, { resolve, reject });
    ws.send(JSON.stringify({ id: next, method, params }));
  });
}
async function evaluate(expression) {
  const result = await command('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
  return result.result.value;
}
async function until(expression) {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (await evaluate(expression)) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Timed out: ${expression}`);
}
async function click(text) {
  await evaluate(`[...document.querySelectorAll('button')].find(button => button.textContent.includes(${JSON.stringify(text)})).click()`);
}
async function fill(selector, value) {
  await evaluate(`(() => {
    const field = document.querySelector(${JSON.stringify(selector)});
    const prototype = field.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(prototype, 'value').set.call(field, ${JSON.stringify(value)});
    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
}
async function attach(selector, name, content) {
  await evaluate(`(() => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([${JSON.stringify(content)}], ${JSON.stringify(name)}));
    document.querySelector(${JSON.stringify(selector)}).files = transfer.files;
  })()`);
}
async function login(username) {
  await until(`!!document.querySelector('.login-form')`);
  await fill('input[autocomplete="username"]', username);
  await click('Sign in');
  await until(`!!document.querySelector('.sidebar')`);
}
async function logout() {
  await evaluate(`document.querySelector('.user-card').click()`);
  await until(`!!document.querySelector('.login-form')`);
}
try {
  await command('Runtime.enable');
  await command('Page.navigate', { url: baseUrl });
  await login('curator');
  await click('Datasets');
  await fill('input[name="name"]', 'Browser dataset');
  await fill('input[name="labelColumn"]', 'label');
  await attach('input[name="file"]', 'data.csv', 'feature,label\n1,0\n2,1\n');
  await click('Register dataset');
  await until(`document.body.textContent.includes('Dataset registered and')`);
  await logout();
  await login('engineer');
  await click('Models');
  await until(`document.querySelector('select[name="datasetId"]').options.length > 1`);
  await fill('input[name="name"]', 'Browser classifier');
  await evaluate(`(() => {
    const select = document.querySelector('select[name="datasetId"]');
    select.value = select.options[1].value;
    select.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  await fill('input[name="trainingRecord"]', 'browser-run-1');
  await attach('.upload-panel input[name="file"]', 'model.onnx', 'os.system(unsafe)');
  await click('Upload & scan model');
  await until(`document.body.textContent.includes('Submit correction & rescan')`);
  await attach('.model-card input[name="file"]', 'fixed.onnx', 'corrected model weights');
  await click('Submit correction & rescan');
  await until(`document.body.textContent.includes('Rescan complete: PendingReview')`);
  await logout();
  await login('analyst');
  await click('Models');
  await until(`!!document.querySelector('.model-card textarea')`);
  await fill('.model-card textarea', 'Reviewed in browser smoke test');
  await click('Approve');
  await until(`document.body.textContent.includes('Promote to registry')`);
  await click('Promote to registry');
  await until(`document.body.textContent.includes('Record runtime alert')`);
  await fill('input[name="confidence"]', '0.95');
  await fill('textarea[name="reason"]', 'External test trigger evidence');
  await click('Record runtime alert');
  await until(`document.body.textContent.includes('Model status: Quarantined')`);
  await click('Audit log');
  await until(`document.body.textContent.includes('Audit hash chain verified:')`);
  if (errors.length) throw new Error(`Browser errors: ${errors.join(', ')}`);
  console.log('PASS: dataset upload, model quarantine, correction, review, deployment, runtime revocation, audit verification.');
} finally {
  await command('Browser.close').catch(() => {});
  ws.close();
}
