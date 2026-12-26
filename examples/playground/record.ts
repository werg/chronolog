// First: this run's temporary files (its tools' included) live in an owned run directory
import '../../tools/lib/contain-tmp.ts'
import { chromium } from '@playwright/test'
import { writeFile } from 'node:fs/promises'
import { ownedTempDir } from '../../tools/lib/owned-temp.ts'
import { join } from 'node:path'
import process from 'node:process'
import { execFileSync, spawnSync } from 'node:child_process'
import { setTimeout } from 'node:timers/promises'

const url = process.argv[2]
if (!url) throw new Error('Pass the playground URL printed by pnpm demo')
const dir = ownedTempDir('chronolog-film-')
const media = join(import.meta.dirname, 'media')
const browser = await chromium.launch()
const width = 1152, height = 900
const context = await browser.newContext({ viewport: { width, height }, recordVideo: { dir, size: { width, height } } })
const page = await context.newPage()
const transcript: string[] = []
try {
  await page.goto(url)
  const cards = page.locator('.peers article'), policy = page.locator('#policy')
  await cards.first().getByRole('button', { name: 'Reserve seat' }).waitFor()
  await page.waitForFunction(() => !(document.querySelector('#policy') as HTMLSelectElement).disabled, null, { timeout: 60000 })
  await page.addStyleTag({ content: 'main {padding-top:12px} h1 {margin:12px 0;font-size:44px} .controls,.peers,details {margin:8px 0} header {padding-bottom:4px} #film-caption {position:fixed;bottom:0;left:0;right:0;background:#133a31;color:white;text-align:center;padding:15px 32px;font:600 22px/1.35 system-ui;z-index:5}' })
  const caption = async (text: string, action: (() => Promise<void>) | null, seconds: number): Promise<void> => {
    transcript.push(text)
    await page.evaluate(value => {
      let node = document.querySelector('#film-caption')
      if (!node) {
        node = document.createElement('div')
        node.id = 'film-caption'
        document.body.append(node)
      }
      node.textContent = value
    }, text)
    await setTimeout(550)
    if (action) {
      await action()
      await page.waitForFunction(() => !(document.querySelector('#policy') as HTMLSelectElement).disabled)
    }
    await setTimeout(seconds * 1000)
  }
  await caption('Two offline devices share one seat. Each runs its own SQLite replica.', null, 4)
  await caption('Alice signs her reservation at time 10. Her local transaction succeeds.', () => cards.first().locator('.reserve').click(), 4)
  await caption('Bob signs at time 20. His device also shows a successful booking.', () => cards.last().locator('.reserve').click(), 5)
  await caption('Deliver Bob’s request to Alice. She already knows about the earlier booking.', () => page.locator('#ba').click(), 6)
  await caption('Now deliver Alice’s request. Bob replays both. His receipt changes to already_reserved.', () => page.locator('#ab').click(), 7)
  await caption('Both hold the same state root, although each saw its own request arrive first.', null, 5)
  await caption('Switch the SQL policy. The waitlist uses the same signed requests.', async () => { await policy.selectOption('waitlist') }, 7)
  await caption('Alice holds the seat. Bob is on the waitlist. Both requests are accepted.', null, 6)
  await caption('Start a fresh run and give Bob the earlier author time to reverse the winner.', null, 5)
} finally {
  await context.close()
  await browser.close()
}
const video = page.video()
if (!video) throw new Error('Playwright did not record a video')
const raw = await video.path()
// Trim the uncaptioned device boot by finding the first frame with the dark caption bar.
const filters = 'crop=32:16:16:ih-24,blackdetect=d=0.1:pix_th=0.3:pic_th=0.98'
const scan = spawnSync('ffmpeg', ['-i', raw, '-vf', filters, '-an', '-f', 'null', '-'], { encoding: 'utf8' })
const start = [...scan.stderr.matchAll(/black_start:([\d.]+) black_end:([\d.]+)/g)].find(m => Number(m[2]) - Number(m[1]) > 15)?.[1] ?? '0'
execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-ss', start, '-i', raw, '-an', '-c:v', 'libx264', '-threads', '2', '-crf', '20', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', join(media, 'reservations.mp4')])
await writeFile(join(media, 'transcript.txt'), transcript.join('\n\n') + '\n')
