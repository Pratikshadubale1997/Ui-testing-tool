const isHosted = process.env.VERCEL === '1';

function scanOrigin(value) {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' && !url.username && !url.password) return url.origin;
  } catch {}
  return null;
}

const approvedOrigins = new Set(
  (process.env.UI_TEST_ORIGINS || 'https://example.com')
    .split(',')
    .map(value => scanOrigin(value.trim()))
    .filter(Boolean),
);

function isScanUrlAllowed(value) {
  return approvedOrigins.has(scanOrigin(value));
}

async function launchHostedBrowser(puppeteer) {
  const { default: chromium } = await import('@sparticuz/chromium');
  return puppeteer.launch({
    args: chromium.args,
    executablePath: await chromium.executablePath(),
    headless: 'shell',
  });
}

async function createHostedPage(context) {
  const page = await context.newPage();
  await page.setBypassServiceWorker(true);
  await page.setRequestInterception(true);
  page.on('request', request => {
    const allowed = ['GET', 'HEAD'].includes(request.method()) && isScanUrlAllowed(request.url());
    const action = allowed ? request.continue() : request.abort('blockedbyclient');
    action.catch(() => {});
  });
  return page;
}

module.exports = { createHostedPage, isHosted, isScanUrlAllowed, launchHostedBrowser };
