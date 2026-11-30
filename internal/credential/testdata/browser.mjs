import { pathToFileURL } from 'node:url';

const [modulePath, origin, operationId] = process.argv.slice(2);
const { chromium } = await import(pathToFileURL(modulePath));
const sentinel = 'synthetic-SENTINEL-39473-secret-value';
const browser = await chromium.launch({headless:true});
try {
  const context = await browser.newContext({ignoreHTTPSErrors:true});
  const page = await context.newPage();
  let valueRequests = 0;
  let unsafeRequest = false;
  let unsafeLog = false;
  page.on('request', request => {
    if (request.url().includes(sentinel)) unsafeRequest = true;
    if ((request.postData() || '').includes(sentinel)) {
      valueRequests++;
      if (request.url() !== origin + '/credential-api/api/operations/' + operationId + '/save') unsafeRequest = true;
    }
  });
  page.on('console', event => { if (event.text().includes(sentinel)) unsafeLog = true; });
  page.on('pageerror', error => { if (error.message.includes(sentinel)) unsafeLog = true; });
  await page.goto(origin + '/credentials/' + operationId);
  await page.locator('#form').waitFor({state:'visible'});
  const portal = new URL(page.url()).pathname.startsWith('/credential-api/');
  const session = (await context.cookies()).find(cookie => cookie.name.endsWith('credential-session'));
  const scoped = portal ? session?.name === '__Secure-credential-session' && session?.path === '/credential-api' : session?.name === '__Host-credential-session' && session?.path === '/';
  await page.locator('input[name="client_id"]').fill('synthetic-client');
  await page.locator('input[name="client_secret"]').fill(sentinel);
  await page.locator('input[name="file"]').setInputFiles({name:'credential.json',mimeType:'application/json',buffer:Buffer.from('synthetic-file-contents')});
  const region = page.locator('select[name="region"]');
  if (await region.count()) await region.selectOption('eu');
  await page.locator('#approve').check();
  await page.getByRole('button',{name:'Save',exact:true}).click();
  await page.getByRole('status').filter({hasText:'Operation: complete'}).waitFor();
  const stored = await page.evaluate(() => JSON.stringify({local:localStorage,session:sessionStorage}));
  const residual = await page.locator('#fields input, #fields select').evaluateAll(inputs => inputs.some(input => input.value !== ''));
  const ended = !(await context.cookies()).some(cookie => cookie.name.endsWith('credential-session'));
  if (stored.includes(sentinel) || residual || unsafeLog || unsafeRequest || valueRequests !== 1 || !session?.httpOnly || !session?.secure || !scoped || !ended) throw new Error('Browser credential isolation failed');
  console.log('Browser text, file, multiple fields, OAuth, cookies and value isolation passed');
} finally {
  await browser.close();
}
