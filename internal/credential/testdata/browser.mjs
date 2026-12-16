import { pathToFileURL } from 'node:url';

const [modulePath, origin, operationId, mode, operationName, installation, consumersJSON] = process.argv.slice(2);
const consumers = JSON.parse(consumersJSON).map(consumer => (consumer.kind === 'ModelConfig' ? 'Model' : consumer.kind) + ' ' + consumer.name);
const { chromium } = await import(pathToFileURL(modulePath));
const sentinel = 'synthetic-SENTINEL-39473-secret-value';
const browser = await chromium.launch({headless:true});
try {
  const context = await browser.newContext({ignoreHTTPSErrors:true});
  let page = await context.newPage();
  if (mode === 'popup') {
    // As the portal does: a window opened by script, without a handle back to its opener.
    const [popup] = await Promise.all([context.waitForEvent('page'), page.evaluate(url => { window.open(url, 'credential', 'popup,noopener,noreferrer'); }, origin + '/credentials/' + operationId)]);
    page = popup;
  }
  let valueRequests = 0;
  let unsafeRequest = false;
  let unsafeLog = false;
  page.on('request', request => {
    if (request.url().includes(sentinel)) unsafeRequest = true;
    if ((request.postData() || '').includes(sentinel)) {
      valueRequests++;
      if (request.url() !== origin + '/credentials/api/v1/operations/' + operationId + '/save') unsafeRequest = true;
    }
  });
  page.on('console', event => { if (event.text().includes(sentinel)) unsafeLog = true; });
  page.on('pageerror', error => { if (error.message.includes(sentinel)) unsafeLog = true; });
  if (mode !== 'popup') await page.goto(origin + '/credentials/' + operationId);
  await page.locator('#form').waitFor({state:'visible'});
  const approval = 'I checked the Secret, its namespace and what uses it.';
  const title = await page.locator('h1').textContent();
  const purpose = await page.locator('#purpose').textContent();
  const approve = await page.getByLabel(approval).count();
  const deadline = await page.locator('#deadline').textContent();
  const banner = await page.getByRole('status').textContent();
  const facts = await page.locator('#facts').textContent();
  const expectedTitle = (mode === 'update' ? 'Replace' : 'Add') + ' credential for ' + operationName +
    (consumers.length > 1 ? ' and ' + (consumers.length - 1) + ' more' : '');
  const expectedPurpose = mode === 'commit' ? 'after the pull request merges and Flux applies it.' : 'as soon as you save.';
  const named = await page.locator('#facts dd').allTextContents();
  const destination = named.some(fact => fact.endsWith(' in namespace tenant')) && consumers.every(consumer => named.includes(consumer)) && await page.locator('#installation').textContent() === installation;
  if (title !== expectedTitle || await page.title() !== title || !purpose.includes(expectedPurpose) || approve !== 1 || !destination || facts.includes('provider.example.test') || !/^Request expires in \d+ minutes?\.$/.test(deadline) || banner !== '') throw new Error('Confirmation copy: ' + JSON.stringify({title, purpose, approve, facts, deadline, banner}));
  const session = (await context.cookies()).find(cookie => cookie.name.endsWith('credential-session'));
  const scoped = session?.name === '__Host-credential-session' && session?.path === '/';
  await page.locator('input[name="client_id"]').fill('synthetic-client');
  await page.locator('input[name="client_secret"]').fill(sentinel);
  await page.locator('input[name="file"]').setInputFiles({name:'credential.json',mimeType:'application/json',buffer:Buffer.from('synthetic-file-contents')});
  const region = page.locator('select[name="region"]');
  if (await region.count()) await region.selectOption('eu');
  await page.getByLabel(approval).check();
  const save = page.getByRole('button',{name:mode === 'commit' ? 'Encrypt credential' : 'Save credential',exact:true});
  await save.click();
  await page.getByRole('status').filter({hasText: mode === 'commit' ? 'Credential encrypted' : 'Credential saved'}).waitFor();
  if (mode === 'commit' && !(await page.getByRole('status').textContent()).includes('finish opening the pull request')) throw new Error('Commit confirmation did not direct the person back to their client');
  const stored = await page.evaluate(() => JSON.stringify({local:localStorage,session:sessionStorage}));
  const residual = await page.locator('#fields input, #fields select').evaluateAll(inputs => inputs.some(input => input.value !== ''));
  const ended = !(await context.cookies()).some(cookie => cookie.name.endsWith('credential-session'));
  if (stored.includes(sentinel) || residual || unsafeLog || unsafeRequest || valueRequests !== 1 || !session?.httpOnly || !session?.secure || !scoped || !ended) throw new Error('Browser credential isolation failed');
  if (mode === 'popup') await page.waitForEvent('close', {timeout: 10000});
  console.log('Browser destination, text, file, multiple fields, OAuth, cookies and value isolation passed');
} finally {
  await browser.close();
}
