const isHosted = process.env.VERCEL === '1' || process.env.UI_AGENT_HOSTED === '1';
const testLoginOrigin = 'https://appdev.hsehub.nl';
const pagesSubmittingLogin = new WeakSet();
const hsehubImageOrigins = new Set([
  'https://ucarecdn.com',
  'https://5t61ut5p19.ucarecd.net',
]);
const hsehubStylesheets = new Set([
  'https://cdnjs.cloudflare.com/ajax/libs/bootstrap-datepicker/1.9.0/css/bootstrap-datepicker.min.css',
  'https://cdnjs.cloudflare.com/ajax/libs/bootstrap-datetimepicker/4.17.43/css/bootstrap-datetimepicker.min.css',
  'https://cdnjs.cloudflare.com/ajax/libs/bootstrap-datetimepicker/4.17.43/css/bootstrap-datetimepicker-standalone.css',
  'https://cdnjs.cloudflare.com/ajax/libs/clockpicker/0.0.7/bootstrap-clockpicker.min.css',
  'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/5.13.0/css/all.min.css',
  'https://cdnjs.cloudflare.com/ajax/libs/intro.js/5.0.0/introjs.min.css',
  'https://code.jquery.com/ui/1.13.2/themes/smoothness/jquery-ui.css',
  'https://unpkg.com/vue-multiselect@2.1.0/dist/vue-multiselect.min.css',
]);
const hsehubStyleScripts = new Set([
  'https://cdn.tailwindcss.com/',
  'https://cdn.tailwindcss.com/3.4.17',
  'https://kit.fontawesome.com/e756ddf7fb.js',
]);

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

// HSEHub's public site config declares these render dependencies. Keep remote
// scripts pinned to the paths it loads and leave API and navigation rules intact.
function isHsehubRenderAsset(value, origin, resource) {
  if (!origin) return false;
  const { pathname, search } = new URL(value);
  const assetPath = origin + pathname;
  switch (resource) {
    case 'script':
      return !search && hsehubStyleScripts.has(assetPath);
    case 'stylesheet':
      return hsehubStylesheets.has(assetPath) ||
        origin === 'https://fonts.googleapis.com' ||
        (origin === 'https://ka-p.fontawesome.com' && pathname.startsWith('/releases/')) ||
        (origin === 'https://kit-uploads.fontawesome.com' && pathname.startsWith('/e756ddf7fb/'));
    case 'font':
      return origin === 'https://fonts.gstatic.com' ||
        (origin === 'https://cdnjs.cloudflare.com' && pathname.startsWith('/ajax/libs/font-awesome/5.13.0/webfonts/')) ||
        (origin === 'https://ka-p.fontawesome.com' && pathname.startsWith('/releases/')) ||
        (origin === 'https://kit-uploads.fontawesome.com' && pathname.startsWith('/e756ddf7fb/'));
    case 'image':
      return hsehubImageOrigins.has(origin) && /^\/[0-9a-f-]{36}(?:\/|$)/i.test(pathname);
    default:
      return false;
  }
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
  const executablePath = process.env.UI_AGENT_CHROMIUM_EXECUTABLE;
  if (executablePath) {
    return puppeteer.launch({
      executablePath,
      // New headless: the old headless build cannot create browser contexts,
      // which the hosted analyse route needs to keep scans isolated.
      headless: 'new',
      args: ['--no-sandbox', '--disable-dev-shm-usage'],
    });
  }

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
    const hsehubAsset = targetOrigin === testLoginOrigin && isHsehubRenderAsset(requestUrl, origin, resource);
    const loginPost = request.method() === 'POST'
      && isHostedLoginAllowed(target) && pagesSubmittingLogin.has(page);
    const allowed = (readOnly && (sameOrigin || embeddedImage || hsehubAsset)) || (sameOrigin && loginPost);
    const action = allowed ? request.continue() : request.abort('blockedbyclient');
    action.catch(() => {});
  });
  return page;
}

module.exports = { createHostedPage, isHosted, isHostedLoginAllowed, isScanUrlAllowed, launchHostedBrowser, withHostedLogin };
