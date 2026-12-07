package credential

import (
	"bytes"
	"errors"
	"html/template"
	"net/http"
	"net/url"
)

// otherLoginMarker is set on the page's body when the session is another sign-in than the
// operation's, so the script offers a sign-in with another login instead of reading the request.
const otherLoginMarker = "data-other-login"

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Enter a credential</title><link rel="stylesheet" href="/credentials/app.css"><script defer src="/credentials/app.js"></script></head>
<body><main>
<p class="eyebrow" id="installation">Giant Swarm</p>
<h1 id="title">Enter a credential</h1>
<div id="message" class="alert neutral" role="status" aria-live="polite" tabindex="-1"><strong>Loading the request…</strong></div>
<section id="confirmation" aria-labelledby="confirmation-title" hidden><h2 id="confirmation-title">What you are about to save</h2><p id="purpose" class="purpose"></p><dl id="facts"></dl><details><summary>Technical details</summary><dl id="details"></dl></details></section>
<form id="form" hidden><fieldset id="fields" aria-describedby="fields-hint"><legend>Enter the value</legend><p class="hint" id="fields-hint">It is not shown again after you save.</p></fieldset>
<label class="check"><input id="approve" type="checkbox" required> <span id="approve-text">I checked the installation and where the value is sent.</span></label>
<div class="actions"><button id="save" class="primary" type="submit">Save credential</button><button id="cancel" type="button">Cancel request</button></div>
<p id="deadline" class="deadline" aria-live="polite"></p></form>
<div class="actions" id="after" hidden><button id="signout" class="primary" type="button" hidden>Sign in with another login</button><button id="reload" type="button" hidden>Reload the request</button></div>
</main></body></html>`

const script = `'use strict';
const message = document.getElementById('message');
const form = document.getElementById('form');
const confirmation = document.getElementById('confirmation');
const facts = document.getElementById('facts');
const details = document.getElementById('details');
const fields = document.getElementById('fields');
const save = document.getElementById('save');
const after = document.getElementById('after');
const signout = document.getElementById('signout');
const reload = document.getElementById('reload');
const id = location.pathname.split('/').pop();
const endpoint = '/credentials/api/v1/operations/' + encodeURIComponent(id);
const deadline = document.getElementById('deadline');
let countdown;
const startAgain = 'Start again from where you were asked for the credential.';
let operation, csrf;
function show(tone, title, text) {
  message.className = 'alert ' + tone; message.replaceChildren();
  const heading = document.createElement('strong'); heading.textContent = title; message.append(heading);
  if (text) { const p = document.createElement('p'); p.textContent = text; message.append(p); }
}
function idle() { message.className = ''; message.replaceChildren(); }
function offer(button) { after.hidden = false; button.hidden = false; }
function list(items) { return items.length < 2 ? items.join('') : items.slice(0, -1).join(', ') + ' and ' + items[items.length - 1]; }
function remaining() {
  const left = new Date(operation.expiresAt) - Date.now();
  if (left <= 0) { clearInterval(countdown); deadline.className = 'deadline warning'; deadline.textContent = 'This request has expired. ' + startAgain; save.disabled = true; return; }
  const minutes = Math.ceil(left / 60000);
  deadline.className = left <= 120000 ? 'deadline warning' : 'deadline';
  deadline.textContent = 'Save before ' + new Date(operation.expiresAt).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'}) + ' (' + (minutes === 1 ? '1 minute' : minutes + ' minutes') + ' left).';
}
function fact(list, label, values) {
  const term = document.createElement('dt'); term.textContent = label; list.append(term);
  for (const value of values) { const item = document.createElement('dd'); item.textContent = value; list.append(item); }
}
function account(name) { const parts = name.split(':'); return parts.length === 4 && parts[0] === 'system' ? parts[3] : name; }
function saved() { document.getElementById('confirmation-title').textContent = 'What was saved'; }
function finish() { clearInterval(countdown); setTimeout(() => { window.close(); }, 5000); }
function clear() { form.reset(); for (const input of fields.querySelectorAll('input,select')) input.value = ''; }
async function request(path, options) {
  let response;
  try { response = await fetch(path, options); } catch (error) { throw {status: 0}; }
  let body = {};
  try { body = await response.json(); } catch (error) { body = {}; }
  if (!response.ok) throw {status: response.status, type: body.type || '', detail: body.detail || ''};
  return body;
}
function failure(error, saving) {
  switch (error.status) {
  case 403:
    if (error.type === '` + namespaceNotServedType + `') return {title: 'This namespace is not served', text: 'The credential service no longer accepts requests in this namespace. ' + startAgain, final: true};
    if (error.detail.startsWith('this operation was opened for another sign-in')) return {otherLogin: true};
    if (error.detail.startsWith('the cluster did not accept this sign-in')) return {title: 'The cluster did not accept this sign-in', text: 'Sign in again. If it happens again, ask an admin.', signIn: true, final: true};
    return {title: saving ? 'Not saved' : 'You cannot save this credential', text: 'Your account may not write Secrets in this namespace. Ask an admin of the namespace to save the credential, or to give you write access to Secrets.', final: true};
  case 404: return {title: 'This request is gone', text: 'It was saved, cancelled or has expired. ' + startAgain, final: true};
  case 409:
    if (error.detail.startsWith('the Secret already exists')) return {title: 'This Secret already exists', text: 'The request creates the Secret, but it is already in the cluster. Ask for the request to be started again as an update.', final: true};
    if (error.detail.startsWith('the Secret to update no longer exists')) return {title: 'This Secret no longer exists', text: 'The request updates the Secret, but it is not in the cluster. Ask for the request to be started again to create it.', final: true};
    if (error.detail.startsWith('the value is saved but its destinations')) return {title: 'Saved, but not finished', text: 'The value is saved, but where it may be sent is not recorded yet, so it is not used. Save again to finish; the value is not written twice.'};
    if (error.type === '` + destinationListMissingType + `') return {title: 'This namespace is not ready for credentials', text: 'Its destination list is missing, so nothing was saved. Ask an admin of the platform to set the namespace up, then save again.'};
    if (error.type === '` + destinationListFullType + `') return {title: 'This namespace has no room for more destinations', text: 'Its destination list is full, so nothing was saved. Ask an admin of the platform.', final: true};
    if (error.detail.startsWith('save outcome is uncertain')) return {title: 'The save may not have finished', text: 'Check whether the credential arrived before you start again. ' + startAgain, final: true};
    return {title: 'This request changed', text: 'Reload it and check it again before you enter the value.', reload: true, final: true};
  case 400:
    if (error.detail.startsWith('the encrypted values exceed')) return {title: 'Not saved', text: 'The values are too large for one Secret once encrypted. Enter smaller values, then save again.'};
    return {title: 'Not saved', text: 'A value does not match what the request asks for. Check the values, then save again.'};
  case 429: return {title: 'Too many requests', text: 'Wait a minute, then try again.'};
  default: return {title: 'The credential service is unavailable', text: 'Try again in a few minutes.'};
  }
}
function report(error, saving) {
  const f = failure(error, saving);
  if (f.otherLogin) { form.hidden = true; otherLogin(); message.focus(); return; }
  show('danger', f.title, f.text);
  if (f.final) form.hidden = true;
  if (f.reload) offer(reload);
  if (f.signIn) { signout.textContent = 'Sign in again'; offer(signout); }
  message.focus();
}
function otherLogin() {
  show('danger', 'This request was started with another login', 'Sign in the same way as when the request was started: the same sign-in option and account.');
  offer(signout);
}
function upload(field) { return field.type === 'string' && !!field.contentMediaType; }
function input(name, field, required) {
  let element;
  if (field.enum && field.enum.length) {
    element = document.createElement('select');
    const empty = document.createElement('option'); empty.value = ''; empty.textContent = 'Choose'; element.append(empty);
    for (const choice of field.enum) { const option = document.createElement('option'); option.value = choice; option.textContent = choice; element.append(option); }
  } else {
    element = document.createElement('input');
    element.type = upload(field) ? 'file' : field.type === 'boolean' ? 'checkbox' : field.type === 'number' || field.type === 'integer' ? 'text' : 'password';
    if (field.type === 'number' || field.type === 'integer') element.inputMode = field.type === 'integer' ? 'numeric' : 'decimal';
    if (upload(field) && field.contentMediaType === 'application/json') element.accept = 'application/json,.json';
  }
  element.name = name; element.autocomplete = 'off';
  element.required = required && field.type !== 'boolean';
  if (field.minLength) element.minLength = field.minLength;
  if (field.maxLength) element.maxLength = field.maxLength;
  return element;
}
function properties() { return (operation.fields && operation.fields.properties) || {}; }
function only() { return operation.verb === 'update' && !Object.keys(properties()).length; }
async function start() {
  if (document.body.hasAttribute('` + otherLoginMarker + `')) { otherLogin(); return; }
  const result = await request(endpoint, {credentials:'same-origin', cache:'no-store', headers:{'X-Credential-Request':'1'}});
  operation = result.operation; csrf = result.csrf;
  document.getElementById('installation').textContent = operation.installation;
  const consumers = operation.consumers.map(consumer => consumer.kind + ' ' + consumer.name);
  const destinations = [...new Set(operation.consumers.flatMap(consumer => consumer.destinations))].sort();
  const title = (only() ? 'Add credential destinations for ' : 'Credential for ') + (consumers.length > 1 ? consumers[0] + ' and ' + (consumers.length - 1) + ' more' : consumers[0]);
  document.getElementById('title').textContent = title; document.title = title;
  document.getElementById('purpose').textContent = (only() ?
      'The credential ' + operation.secret + ' keeps its value and the destinations it already has. It will also be sent to ' + list(destinations) + ', for ' + list(consumers) + '.' :
      list(consumers) + ' will send it to ' + list(destinations) + '.') +
    (operation.mode === 'commit' ? ' The change is put into a pull request and takes effect once that pull request is merged.' : ' It takes effect as soon as you save.');
  document.getElementById('approve-text').textContent = (only() ? 'Also send it to ' : 'Send it to ') + list(destinations) + '.';
  fact(facts, 'Used by', consumers);
  fact(facts, only() ? 'Also sent to' : 'Sent to', destinations);
  fact(facts, 'Installation', [operation.installation + ' · ' + operation.namespace]);
  if (operation.verb === 'update' && !only()) fact(facts, 'Replaces', ['Every value the credential holds now. Where it is already sent stays as it is.']);
  if (operation.description) fact(facts, 'Note', [operation.description]);
  fact(details, 'Secret', [operation.secret + ' in ' + operation.namespace]);
  fact(details, 'Saved as', [only() ? (operation.mode === 'commit' ? 'A change to the namespace\'s destination list for a pull request' : 'A change to the namespace\'s destination list') :
    operation.mode === 'commit' ? 'An encrypted file for a pull request' : 'A Secret written to the cluster with your sign-in']);
  fact(details, 'Request', [operation.id]);
  fact(details, 'Requested by', [operation.manager]);
  fact(details, 'Your sign-in', [operation.person.issuer + ' · ' + operation.person.subject]);
  if (operation.actor) fact(details, 'Started by', [operation.actor.issuer + ' · ' + operation.actor.subject + ', verified by ' + account(operation.manager)]);
  fact(details, 'Expires', [new Date(operation.expiresAt).toLocaleString()]);
  confirmation.hidden = false;
  if (operation.state === 'complete') { saved(); show('success', 'This request is already saved', 'The value is not shown again. You can close this window.'); return; }
  if (operation.state === 'cancelled') { confirmation.hidden = true; show('neutral', 'This request was cancelled', 'Nothing was saved. ' + startAgain); return; }
  if (operation.state !== 'pending') { show('danger', 'An earlier save of this request did not finish', startAgain); return; }
  const required = (operation.fields && operation.fields.required) || [];
  if (only()) { fields.hidden = true; save.textContent = 'Add destinations'; }
  for (const [name, field] of Object.entries(properties())) {
    const element = input(name, field, required.includes(name));
    const box = document.createElement('div'); box.className = element.type === 'checkbox' ? 'field check' : 'field';
    element.id = 'field-' + Object.keys(operation.fields.properties).indexOf(name);
    const label = document.createElement('label'); label.htmlFor = element.id;
    label.textContent = (field.title || name) + (required.includes(name) || field.type === 'boolean' ? '' : ' (optional)');
    if (element.type === 'checkbox') box.append(element, label); else box.append(label, element);
    if (field.description) {
      const hint = document.createElement('p'); hint.className = 'hint'; hint.id = element.id + '-hint'; hint.textContent = field.description;
      element.setAttribute('aria-describedby', hint.id); box.append(hint);
    }
    fields.append(box);
  }
  idle();
  form.hidden = false;
  remaining(); countdown = setInterval(remaining, 15000);
}
form.addEventListener('submit', async event => {
  event.preventDefault(); const values = Object.create(null);
  try {
    for (const [name, field] of Object.entries(properties())) {
      const element = fields.querySelector('[name="' + CSS.escape(name) + '"]');
      if (upload(field)) {
        if (element.files.length) {
          if (element.files[0].size > 65536) { show('danger', 'Not saved', 'The file is larger than 64 KiB.'); message.focus(); return; }
          try { values[name] = new TextDecoder('utf-8', {fatal: true}).decode(await element.files[0].arrayBuffer()); }
          catch { show('danger', 'Not saved', 'The file is not text: only UTF-8 text files can be entered here.'); message.focus(); return; }
        }
      } else if (field.type === 'boolean') values[name] = element.checked;
      else if (element.value !== '') values[name] = element.value;
    }
    fields.disabled = true; save.disabled = true; save.textContent = 'Saving…';
    const result = await request(endpoint + '/save', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json','X-CSRF-Token':csrf}, body:JSON.stringify({version:operation.version, confirmation:operation.confirmation, values})});
    form.hidden = true;
    if (result.state === 'complete' && only()) { saved(); show('success', 'Destinations added', operation.mode === 'commit' ? 'The destination list change is ready for a pull request. You can close this window.' : 'The destinations were added to the namespace\'s list. You can close this window.'); finish(); }
    else if (result.state === 'complete' && operation.mode === 'commit') { saved(); show('success', 'Credential encrypted', 'It is put into a pull request and starts working once that pull request is merged. The value is not shown again. You can close this window.'); finish(); }
    else if (result.state === 'complete') { saved(); show('success', 'Credential saved', 'The value is saved and not shown again. You can close this window.'); finish(); }
    else show('danger', 'The save did not finish', startAgain);
  } catch (error) { report(error, true); }
  finally { clear(); fields.disabled = false; save.disabled = new Date(operation.expiresAt) <= Date.now(); save.textContent = only() ? 'Add destinations' : 'Save credential'; for (const key of Object.keys(values)) delete values[key]; }
});
document.getElementById('cancel').addEventListener('click', async () => {
  clear();
  try {
    await request(endpoint + '/cancel', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json','X-CSRF-Token':csrf}, body:JSON.stringify({version:operation.version})});
    clearInterval(countdown); form.hidden = true; confirmation.hidden = true; show('neutral', 'Request cancelled', 'Nothing was saved. You can close this window.'); finish();
  } catch (error) { report(error, false); }
});
signout.addEventListener('click', async () => {
  signout.disabled = true;
  try { await request('/credentials/signout', {method:'POST', credentials:'same-origin', headers:{'X-Credential-Request':'1'}}); }
  catch (error) { signout.disabled = false; report(error, false); return; }
  location.assign('/credentials/signin?operation=' + encodeURIComponent(id));
});
reload.addEventListener('click', () => { location.reload(); });
window.addEventListener('pagehide', clear);
start().catch(error => { clear(); report(error, false); });
`

// style repeats the Dev Portal agent shell's light tokens (backstage
// packages/app/src/modules/agentShell, theme.ts agentShellLightColors), so the
// page reads as part of the shell. The shell renders light only. A field's edge
// is darker than the shell's #c4d3dc and #b9c8d2, which reach 1.5:1 on white:
// WCAG 1.4.11 asks 3:1 for the boundary that shows where to type.
const style = `:root{color-scheme:light;--bg-app:#f0f4f6;--bg-surface:#ffffff;--fg-primary:#002645;--fg-body:#1b3850;--fg-secondary:#5b6c79;--border-1:#e3ebef;--border-2:#d6e1e7;--bg-solid:#002645;--bg-solid-hover:#001b31;--bg-solid-pressed:#00111f;--fg-solid:#ffffff;--ring:#00609c;--link:#00609c;--link-hover:#002645;--input-border:#7799ae;--input-border-hover:#5f8297;--input-focus-border:#0088db;--input-focus-halo:rgba(0,159,255,.15);--input-radius:10px;--radius:.5rem;--shadow:0 12px 32px rgba(0,38,69,.14);--fg-danger:#c6283a;--bg-success:#ddf5e3;--fg-success:#14612a;--bg-info:#dff1ff;--fg-info:#004a7a}
*{box-sizing:border-box}
body{margin:0;background:var(--bg-app);color:var(--fg-body);font:400 1rem/1.5 'Roboto','Helvetica Neue',Helvetica,Arial,sans-serif}
main{max-width:40rem;margin:2rem auto;padding:1.5rem;background:var(--bg-surface);border:1px solid var(--border-1);border-radius:var(--radius)}
@media (max-width:42rem){main{margin:0;border-width:0;border-radius:0;padding:1rem}}
h1,h2,legend{color:var(--fg-primary)}
h1{font-size:1.5rem;font-weight:600;margin:0 0 1rem}
h2{font-size:1.25rem;font-weight:600;margin:1.5rem 0 .5rem}
.eyebrow{margin:0 0 .25rem;color:var(--fg-secondary);font-size:.875rem}
.alert{background:var(--bg-info);color:var(--fg-info);border-radius:var(--radius);padding:.75rem 1rem}
.alert p{margin:.25rem 0 0}
.alert.danger{background:var(--bg-surface);color:var(--fg-danger);box-shadow:inset 0 0 0 1px var(--fg-danger)}
.alert.success{background:var(--bg-success);color:var(--fg-success)}
.purpose{margin:0 0 1rem;font-size:1.0625rem;color:var(--fg-primary)}
.deadline{margin:.75rem 0 0;color:var(--fg-secondary);font-size:.875rem}
.deadline.warning{color:var(--fg-danger);font-weight:600}
dl{margin:0;display:grid;grid-template-columns:minmax(8rem,auto) 1fr;gap:.25rem 1rem}
dt{grid-column:1;color:var(--fg-secondary)}
dd{grid-column:2;margin:0;overflow-wrap:anywhere;color:var(--fg-primary)}
@media (max-width:30rem){dl{grid-template-columns:1fr}dt,dd{grid-column:1}dt{margin-top:.5rem}}
details{margin-top:1rem;color:var(--fg-secondary);font-size:.875rem}
details dl{margin-top:.5rem}
summary{cursor:pointer;min-height:1.5rem}
fieldset{border:0;margin:1.5rem 0 0;padding:0}
legend{font-size:1.25rem;font-weight:600;padding:0;margin-bottom:.5rem}
.field{margin:0 0 1rem}
.field label{display:block;font-weight:600;margin-bottom:.25rem;color:var(--fg-primary)}
.field.check{display:flex;gap:.5rem;align-items:center}
.field.check label{margin:0}
.hint{margin:.25rem 0 0;color:var(--fg-secondary);font-size:.875rem}
input:not([type=checkbox]),select{width:100%;min-height:2.5rem;padding:.5rem .75rem;font:inherit;color:var(--fg-primary);background:var(--bg-surface);border:0;border-radius:var(--input-radius);box-shadow:inset 0 0 0 1px var(--input-border)}
input:not([type=checkbox]):hover,select:hover{box-shadow:inset 0 0 0 1px var(--input-border-hover)}
input:not([type=checkbox]):focus,select:focus{outline:0;box-shadow:inset 0 0 0 1px var(--input-focus-border),0 0 0 3px var(--input-focus-halo)}
input[type=file]{padding:.375rem .5rem}
input[type=checkbox]{width:1.25rem;height:1.25rem;accent-color:var(--bg-solid)}
label.check{display:flex;gap:.5rem;align-items:flex-start;margin:.5rem 0 1rem}
a{color:var(--link);text-decoration:underline 1px;text-underline-offset:.15em}
a:hover{color:var(--link-hover);text-decoration-thickness:2px}
.actions{display:flex;flex-wrap:wrap;gap:.75rem;margin-top:1rem}
button,a.button{min-height:2.5rem;padding:.5rem 1rem;font:inherit;font-weight:600;border-radius:var(--radius);border:1px solid var(--input-border);background:var(--bg-surface);color:var(--fg-primary);cursor:pointer;text-decoration:none;display:inline-flex;align-items:center}
button:hover,a.button:hover{border-color:var(--input-border-hover)}
button.primary,a.button.primary{background:var(--bg-solid);border-color:var(--bg-solid);color:var(--fg-solid)}
button.primary:hover,a.button.primary:hover{background:var(--bg-solid-hover);border-color:var(--bg-solid-hover)}
button.primary:active,a.button.primary:active{background:var(--bg-solid-pressed)}
button:disabled{opacity:.6;cursor:progress}
:focus-visible{outline:2px solid var(--ring);outline-offset:2px}
[hidden]{display:none !important}
`

const namespaceParameter = "namespace"

func listingPagePath(namespace string) string { return browserPrefix + "/namespaces/" + namespace }

func listingSignInPath(namespace string) string {
	return browserPrefix + "/signin?" + url.Values{namespaceParameter: {namespace}}.Encode()
}

const listingPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Namespace credentials</title><link rel="stylesheet" href="/credentials/app.css"><script defer src="/credentials/listing.js"></script></head>
<body><main>
<p class="eyebrow" id="namespace">Giant Swarm</p>
<h1>Namespace credentials</h1>
<p>Registered credentials and where each may be sent. Credential existence and runtime use are not checked.</p>
<div id="message" class="alert neutral" role="status" aria-live="polite" tabindex="-1"><strong>Loading the credentials…</strong></div>
<div id="entries"></div>
<div class="actions" id="after" hidden><a id="signin" class="button primary" href="">Sign in again</a></div>
</main></body></html>`

const listingScript = `'use strict';
const namespace = decodeURIComponent(location.pathname.split('/').pop());
const message = document.getElementById('message');
const entries = document.getElementById('entries');
document.getElementById('namespace').textContent = 'Namespace ' + namespace;
function show(tone, title, text) {
  message.className = 'alert ' + tone; message.replaceChildren();
  const heading = document.createElement('strong'); heading.textContent = title; message.append(heading);
  if (text) { const p = document.createElement('p'); p.textContent = text; message.append(p); }
}
function fact(list, label, values) {
  const term = document.createElement('dt'); term.textContent = label; list.append(term);
  for (const value of values) { const item = document.createElement('dd'); item.textContent = value; list.append(item); }
}
function render(body) {
  if (body.entries.length === 0) { show('neutral', 'No credential entries yet', 'Credential entries appear after a save is applied or an existing credential is registered.'); return; }
  message.className = ''; message.replaceChildren();
  for (const entry of body.entries) {
    const section = document.createElement('section');
    const title = document.createElement('h2'); title.textContent = entry.secret; section.append(title);
    const facts = document.createElement('dl');
    fact(facts, 'May be sent to', entry.destinations.length ? entry.destinations : ['Nowhere']);
    section.append(facts); entries.append(section);
  }
}
async function load() {
  let response;
  try { response = await fetch('/credentials/api/v1/namespaces/' + encodeURIComponent(namespace) + '/credentials', {headers: {'X-Credential-Request': '1'}}); }
  catch (error) { show('danger', 'The credential service is unavailable', 'Check your connection, then reload the page.'); return; }
  let body = {};
  try { body = await response.json(); } catch (error) { body = {}; }
  if (response.ok) { render(body); return; }
  if (response.status === 403) {
    show('danger', 'You cannot see these credentials', body.detail || '');
    const signin = document.getElementById('signin'); signin.href = '/credentials/signin?namespace=' + encodeURIComponent(namespace);
    document.getElementById('after').hidden = false; return;
  }
  if (response.status === 404) { show('danger', 'This namespace is not served', 'Check the namespace in the address.'); return; }
  show('danger', 'The credential service is unavailable', 'Try again in a few minutes.');
}
load();
`

// notice is a page for a browser route that cannot show the form: what happened and, where the
// person can do something, the way forward.
type notice struct {
	Title       string
	Description string
	SignIn      string
}

var noticeTemplate = template.Must(template.New("notice").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title><link rel="stylesheet" href="/credentials/app.css"></head>
<body><main><p class="eyebrow">Enter a credential</p><h1>{{.Title}}</h1><div class="alert danger" role="alert"><p>{{.Description}}</p></div>{{if .SignIn}}<div class="actions"><a class="button primary" href="{{.SignIn}}">Sign in again</a></div>{{end}}</main></body></html>`))

const startAgain = "Start again from where you were asked for the credential."

func operationSignInPath(operation string) string {
	if !validOperationID(operation) {
		return ""
	}
	return browserPrefix + "/signin?" + url.Values{operationKey: {operation}}.Encode()
}

// noticeFor says what err means to the person on a browser route.
func noticeFor(err error) notice {
	switch {
	case errors.Is(err, errSignInMismatch):
		return otherLoginNotice("")
	case errors.Is(err, errTokenRejected):
		return notice{Title: "The cluster did not accept this sign-in", Description: "Sign in again. If it happens again, ask an admin."}
	case errors.Is(err, errOperationGone):
		return notice{Title: "This request is gone", Description: "It was saved, cancelled or has expired. " + startAgain}
	case errors.Is(err, errRateLimited):
		return notice{Title: "Too many sign-ins right now", Description: "Wait a minute, then open the link again."}
	case errors.Is(err, errMalformedRequest):
		return notice{Title: "This link does not work", Description: "Open the link you were sent again, without changing it."}
	case errors.Is(err, errNamespaceNotServed):
		return notice{Title: "This namespace is not served", Description: "Credentials cannot be saved in this namespace. " + startAgain}
	case errors.Is(err, errOperationChanged):
		return notice{Title: "This request changed", Description: "Its namespace changed after the request was made. " + startAgain}
	case errors.Is(err, errNoSession):
		return notice{Title: "Sign-in did not finish", Description: "Open the link you were sent again to start over."}
	default:
		return notice{Title: "The credential service is unavailable", Description: "Try again in a few minutes."}
	}
}

// otherLoginNotice answers a sign-in other than the operation's, which can be the same person's
// other login.
func otherLoginNotice(operation string) notice {
	return notice{Title: "This request was started with another login", Description: "Sign in the same way as when the request was started: the same sign-in option and account.", SignIn: operationSignInPath(operation)}
}

// writeNotice answers a browser route with the HTML notice and the status err maps to.
func writeNotice(writer http.ResponseWriter, err error, n notice) {
	status, _ := problem(err)
	var body bytes.Buffer
	if noticeTemplate.Execute(&body, n) != nil {
		respondError(writer, errDependencyUnavailable)
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(status)
	_, _ = writer.Write(body.Bytes())
}
