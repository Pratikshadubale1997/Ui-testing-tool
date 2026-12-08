const isHosted = process.env.VERCEL === '1';
const testLoginOrigin = 'https://appdev.hsehub.nl';
const pagesSubmittingLogin = new WeakSet();

function scanOrigin(value) {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' && !url.username && !url.password) return url.origin;
  } catch {}
  return null;
}

const approvedOrigins = new Set(
  (process.env.UI_TEST_ORIGINS || `https://example.com,${testLoginOrigin}`)
    .split(',')
    .map(value => scanOrigin(value.trim()))
    .filter(Boolean),
);

function isScanUrlAllowed(value) {
  return approvedOrigins.has(scanOrigin(value));
}

function isHostedLoginAllowed(value) {
  return scanOrigin(value) === testLoginOrigin && isScanUrlAllowed(value);
}

async function withHostedLogin(page, submit) {
  pagesSubmittingLogin.add(page);
  try {
    return await submit();
  } finally {
    pagesSubmittingLogin.delete(page);
  }
}

async function launchHostedBrowser(puppeteer) {
  const { default: chromium } = await import('@sparticuz/chromium');
  return puppeteer.launch({
    args: chromium.args,
    executablePath: await chromium.executablePath(),
    headless: 'shell',
  });
}

async function createHostedPage(context, target) {
  const page = await context.newPage();
  const targetOrigin = scanOrigin(target);
  await page.setBypassServiceWorker(true);
  await page.setRequestInterception(true);
  page.on('request', request => {
    const requestUrl = request.url();
    const origin = scanOrigin(requestUrl);
    const sameOrigin = origin === targetOrigin;
    const readOnly = request.method() === 'GET' || request.method() === 'HEAD';
    const resource = request.resourceType();
    const embeddedImage = resource === 'image' && requestUrl.startsWith('data:image/');
    const hsehubFont = targetOrigin === testLoginOrigin && (
      (resource === 'stylesheet' && origin === 'https://fonts.googleapis.com') ||
      (resource === 'font' && origin === 'https://fonts.gstatic.com')
    );
    const loginPost = request.method() === 'POST'
      && isHostedLoginAllowed(target) && pagesSubmittingLogin.has(page);
    const allowed = (readOnly && (sameOrigin || embeddedImage || hsehubFont)) || (sameOrigin && loginPost);
    const action = allowed ? request.continue() : request.abort('blockedbyclient');
    action.catch(() => {});
  });
  return page;
}

module.exports = { createHostedPage, isHosted, isHostedLoginAllowed, isScanUrlAllowed, launchHostedBrowser, withHostedLogin };
