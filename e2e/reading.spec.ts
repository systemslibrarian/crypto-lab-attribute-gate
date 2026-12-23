import { expect, test } from '@playwright/test';

const links = [
  ['doi:10.1145/3133956.3134014', 'https://doi.org/10.1145/3133956.3134014'],
  ['doi:10.1145/3658644.3670321', 'https://doi.org/10.1145/3658644.3670321'],
  ['doi:10.1007/978-3-662-47854-7_19', 'https://doi.org/10.1007/978-3-662-47854-7_19'],
  ['doi:10.1016/j.tcs.2016.12.027', 'https://doi.org/10.1016/j.tcs.2016.12.027'],
  ['doi:10.1109/SP.2007.11', 'https://doi.org/10.1109/SP.2007.11'],
  ['doi:10.1007/11426639_27', 'https://doi.org/10.1007/11426639_27'],
  ['doi:10.1145/1180405.1180418', 'https://doi.org/10.1145/1180405.1180418'],
  ['doi:10.1007/978-3-030-75539-3_5', 'https://doi.org/10.1007/978-3-030-75539-3_5'],
  ['doi:10.48550/arXiv.2002.07811', 'https://doi.org/10.48550/arXiv.2002.07811'],
  ['doi:10.1109/ACCESS.2019.2953300', 'https://doi.org/10.1109/ACCESS.2019.2953300'],
  ['doi:10.1007/s10623-022-01093-5', 'https://doi.org/10.1007/s10623-022-01093-5'],
  ['Official source (no DOI)', 'https://www.etsi.org/deliver/etsi_ts/103500_103599/103532/01.02.01_60/ts_103532v010201p.pdf'],
  ['Official source (no DOI)', 'https://www.etsi.org/deliver/etsi_ts/103400_103499/103458/01.01.01_60/ts_103458v010101p.pdf'],
  ['doi:10.6028/NIST.SP.800-162', 'https://doi.org/10.6028/NIST.SP.800-162'],
] as const;

test('Further reading is visible outside main in pinned order on initial load and with Challenge selected', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true', { timeout: 180_000 });
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  const rendered = section.locator('li > a');
  await expect(rendered).toHaveCount(links.length);
  await expect(rendered).toHaveText(links.map(([text]) => text));
  for (const [index, [, href]] of links.entries()) await expect(rendered.nth(index)).toHaveAttribute('href', href);
  await page.goto('./#challenge');
  await expect(page.locator('#student-code')).toBeVisible();
  await expect(section).toBeVisible();
});
