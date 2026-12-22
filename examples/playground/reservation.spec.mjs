import { test, expect } from '@playwright/test'

for (const bobFirst of [false, true]) for (const bobDeliversFirst of [false, true]) {
  test(`replay both policies, Bob earlier=${bobFirst}, Bob delivers first=${bobDeliversFirst}`, async ({ page }) => {
    if (bobDeliversFirst) await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('./')
    const cards = page.locator('.peers article'), alice = cards.first(), bob = cards.last()
    await expect(alice.locator('.holder')).toHaveText('Available', { timeout: 30_000 })
    if (bobFirst) await bob.locator('input').fill('5')
    for (const card of [bob, alice]) await card.getByRole('button', { name: 'Reserve seat' }).click()
    await expect(bob.locator('.holder')).toHaveText('Bob')
    await expect(alice.locator('.holder')).toHaveText('Alice')
    for (const id of bobDeliversFirst ? ['ba','ab'] : ['ab','ba']) await page.locator('#' + id).click()
    const winner = bobFirst ? 'Bob' : 'Alice', loser = bobFirst ? 'Alice' : 'Bob'
    await expect(page.getByRole('status')).toHaveText('Both replicas have the same state root.')
    await expect(alice.locator('.holder')).toHaveText(winner)
    await expect(bob.locator('tbody tr').first()).toContainText('Bob')
    await expect(alice.locator('tbody tr').first()).toContainText('Alice')
    await expect(alice.locator('tbody tr').filter({ hasText: loser })).toContainText('already_reserved')
    const ids = await alice.locator('.ids dd').allTextContents()
    expect(ids).toHaveLength(2)
    for (const id of ids) expect(id).toMatch(/^[a-f0-9]{64}$/)
    for (const policy of ['waitlist', 'strict']) {
      await page.locator('#policy').selectOption(policy)
      for (const card of [alice, bob]) {
        await expect(card.locator('.waitlist')).toHaveText(policy === 'strict' ? '—' : loser)
        await expect(card.locator('.holder')).toHaveText(winner)
        await expect(card.locator('tbody tr').filter({ hasText: loser })).toContainText(policy === 'strict' ? 'already_reserved' : 'accepted')
        expect((await card.locator('.ids dd').allTextContents()).sort()).toEqual([...ids].sort())
      }
      await expect(alice.locator('.root')).toHaveText(/** @type {string} */ (await bob.locator('.root').textContent()))
    }
  })
}

test('switch before delivery, break a timestamp tie, and reset both stores', async ({ page }) => {
  await page.goto('./')
  const alice = page.locator('.peers article').first(), bob = page.locator('.peers article').last()
  await expect(page.locator('#policy')).toBeEnabled({ timeout: 30_000 })
  await bob.locator('input').fill('10')
  await page.locator('#policy').selectOption('waitlist')
  for (const card of [alice, bob]) await card.locator('.reserve').click()
  await page.locator('#ab').click()
  await expect(bob.locator('tbody tr')).toHaveCount(2)
  await expect(alice.locator('tbody tr')).toHaveCount(1)
  await page.locator('#policy').selectOption('strict')
  await page.locator('#ba').click()
  await expect(page.getByRole('status')).toHaveText('Both replicas have the same state root.')
  const winner = /** @type {string} */ (await alice.locator('.holder').textContent())
  expect(['Alice', 'Bob']).toContain(winner)
  for (const card of [alice, bob]) {
    await expect(card.locator('.holder')).toHaveText(winner)
    await expect(card.locator('tbody tr').filter({ hasText: 'already_reserved' })).toHaveCount(1)
  }
  await page.locator('#restart').click()
  for (const card of [alice, bob]) {
    await expect(card.locator('.holder')).toHaveText('Available', { timeout: 30_000 })
    await expect(card.locator('tbody')).toHaveText('No requests yet')
  }
})
