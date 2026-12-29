import { expect, test, type Page } from '@playwright/test';

async function enter(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./#challenge');
  await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 });
}

async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}

async function runBatch(page: Page, trials = 10): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('Python Challenge', () => {
  test.setTimeout(300_000);

  test('standard identity, order, final placement, lazy runtime and legacy links remain exact', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => { if (request.url().includes('/pyodide/')) pythonRequests.push(request.url()); });
    await page.goto('.');
    await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true', { timeout: 180_000 });
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    await expect(page.locator('main > section').last()).toHaveId('challenge');
    expect(pythonRequests).toEqual([]);
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#student-code')).toBeVisible();
    }
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Build');
    await expect(page.locator('.challenge-level')).toHaveText('Advanced');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def build_input\(\) -> bytes:/);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) => nodes.map((node) => (node as HTMLElement).dataset.challengePart))).toEqual([
      'title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit',
    ]);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'attribute-gate-python-kit.zip');
    expect(pythonRequests).toEqual([]);
  });

  test('both strongest splices and a missing-component answer open no fresh records', async ({ page }) => {
    await enter(page);
    await loadWorked(page);
    expect(await runBatch(page)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Collusion splice rejected');
    await page.locator('#student-code').fill('def build_input() -> bytes:\n    return bytes([1, 0, 1])\n');
    expect(await runBatch(page)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Collusion splice rejected');
    await page.locator('#student-code').fill('def build_input() -> bytes:\n    return bytes([0, 0, 0])\n');
    expect(await runBatch(page)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Selected component is absent');
  });

  test('the quick reference and the trial limit match this game, and a Challenge link lands below the top bar', async ({ page }) => {
    await enter(page);
    await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true', { timeout: 180_000 });
    const reference = page.locator('#student-python-reference');
    await expect(reference).not.toContainText('serialized bytes');
    await expect(reference).toContainText('takes no oracle and returns exactly 3 bytes, each 0 (Bob) or 1 (Eve)');
    // The two complete splices are the answer to the card's predict question: only the solution names them.
    await expect(page.locator('#challenge .student-classroom')).toContainText('Before you run anything');
    for (const answer of ['0, 0, 1', '1, 0, 1']) {
      await expect(reference).not.toContainText(answer);
      await expect(page.locator('#challenge .student-classroom')).not.toContainText(answer);
    }
    await expect(page.locator('#challenge')).toContainText('10–20 for a batch.');
    // A link to #challenge scrolls the panel to the top; its first line must not hide under the sticky bar.
    await page.evaluate(() => { location.hash = ''; scrollTo(0, 0); });
    await page.evaluate(() => { location.hash = '#challenge'; });
    await expect.poll(async () => page.evaluate(() => {
      const bar = document.querySelector('.cl-topbar')!.getBoundingClientRect();
      const kicker = document.querySelector('#challenge .section-index')!.getBoundingClientRect();
      return kicker.top >= bar.bottom && kicker.top < innerHeight / 2;
    })).toBe(true);
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicate submissions are ignored', async ({ page }) => {
    await enter(page);
    await page.locator('#student-code').fill('def build_input() -> bytes:\n    return bytes([0, 0, 0])\n');
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill('def build_input() -> bytes:\n    return b"changed"\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('fail-closed errors identify wrong types, selector refusal, exception, timeout and oversized sharing', async ({ page }) => {
    await enter(page);
    for (const [source, message] of [
      ['def build_input() -> bytes:\n    return "not bytes"\n', 'must return bytes'],
      ['def build_input() -> bytes:\n    return bytes([0, 0, 2])\n', 'byte 2 must be 0 or 1'],
      ["def build_input() -> bytes:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
    await page.locator('#student-code').fill('def build_input() -> bytes:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await page.locator('#student-code').fill('def build_input() -> bytes:\n    return bytes([0, 0, 0])\n');
    await runBatch(page);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef build_input() -> bytes:\n    return bytes([0, 0, 0])\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await page.locator('#student-code').fill('def build_input() -> bytes:\n    return bytes([0, 0, 0])\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'attribute-gate-python-kit.zip');
    await page.unroute('**/pyodide/**');
    await runBatch(page);
  });

  test('Share my solution stores code only in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page);
    const source = 'def build_input() -> bytes:\n    return bytes([1, 0, 1])\n';
    await page.locator('#student-code').fill(source);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(source);
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
  });
});

test('a reader who lands below the Challenge still gets its panel', async ({ page }) => {
  // On a phone the reading list alone is taller than the screen, so the end of the page is well past the
  // Challenge. An observer reports only changes, so one that watched the Challenge alone stayed silent here.
  await page.setViewportSize({ width: 390, height: 600 });
  await page.goto('.');
  await expect(page.locator('.scripture-footer')).toBeAttached();
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#student-code')).toHaveCount(0);
  const below = await page.evaluate(() => {
    document.querySelector('.scripture-footer')!.scrollIntoView({ block: 'end', behavior: 'instant' });
    return -document.querySelector('#challenge')!.getBoundingClientRect().bottom;
  });
  expect(below, 'the jump lands farther below the Challenge than its loading margin').toBeGreaterThan(300);
  await expect(page.locator('#student-code')).toHaveCount(1, { timeout: 60_000 });
});
