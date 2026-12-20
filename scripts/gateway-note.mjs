#!/usr/bin/env node
// Prints the release-notes line naming the Gateway that this provider's Go SDK shipped with:
//   **Gateway:** Built on Go SDK 5.0.38, released with Gateway 5.4.0
// The Go SDK ships within days of each Gateway, so this is a pairing by date, not a tested minimum.
// Prints nothing when the answer is unknown or a source is unreachable, so a release never fails on it.
//
// Usage: node scripts/gateway-note.mjs [git-ref]   (reads go.mod at the ref, or ./go.mod)

import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const CHANGELOG_URL = 'https://changelog.akeyless.io/'
const GO_PROXY = 'https://proxy.golang.org/github.com/akeylesslabs/akeyless-go'
const PAIRING_DAYS = 45
const TIMEOUT_MS = 15_000

const VERSION = /^\d+\.\d+\.\d+$/
const DATE = /^\d{4}-\d{2}-\d{2}$/
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

export function compareVersions(a, b) {
  const pa = a.split('.').map(Number)
  const pb = b.split('.').map(Number)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0)
    if (diff) return diff
  }
  return 0
}

/** The akeyless-go version go.mod builds with, e.g. { major: '/v5', version: '5.0.38' }. A replace wins. */
export function goSdk(goMod) {
  const replaced =
    /^\s*(?:replace\s+)?github\.com\/akeylesslabs\/akeyless-go(?:\/v\d+)?(?:\s+v\S+)?\s+=>\s+github\.com\/akeylesslabs\/akeyless-go(\/v\d+)?\s+v(\d+\.\d+\.\d+)(?:\s|$)/m.exec(goMod)
  // A replace line also names a version on its left side, so skip lines with "=>".
  const required = /^(?![^\n]*=>)\s*(?:require\s+)?github\.com\/akeylesslabs\/akeyless-go(\/v\d+)?\s+v(\d+\.\d+\.\d+)(?:\s|$)/m.exec(goMod)
  const match = replaced ?? required
  return match ? { major: match[1] ?? '', version: match[2] } : null
}

function isoDate(text) {
  // The changelog writes both "Feb 16, 2025" and "Apr 30 2024", so the comma is optional.
  const match = /^([A-Za-z]{3})[a-z]*\.? (\d{1,2})(?:,? (\d{4}))?$/.exec(text.trim())
  if (!match) return null
  const month = MONTHS.indexOf(match[1])
  if (month < 0) return null
  return `${match[3] ?? '0000'}-${String(month + 1).padStart(2, '0')}-${match[2].padStart(2, '0')}`
}

/**
 * Gateway version to release date from the changelog's plain-text layout: a version line,
 * a "Date:" line, then "- item" lines. Versions without items are skipped.
 */
export function gatewayDates(text) {
  const dates = new Map()
  let current = null
  const finish = () => {
    if (current?.items) dates.set(current.version, current.date)
  }
  for (const line of text.split('\n')) {
    const trimmed = line.trim()
    // Some headers end with a colon ("3.1.0:"). Without this, the version is lost and its
    // "Date:" line is credited to the version above it.
    const header = /^(\d+\.\d+\.\d+):?$/.exec(trimmed)
    if (header) {
      finish()
      current = { version: header[1], date: null, items: 0 }
      continue
    }
    if (!current) continue
    const date = /^Date:\s*(.+)$/.exec(trimmed)
    if (date) current.date = isoDate(date[1])
    else if (/^-\s+\S/.test(trimmed)) current.items++
  }
  finish()
  repairYears(dates)
  return dates
}

/** A date written without its year ("Sep 16") takes the year of the version before it. */
function repairYears(dates) {
  let previous = ''
  for (const version of [...dates.keys()].sort(compareVersions)) {
    let date = dates.get(version)
    if (date?.startsWith('0000')) {
      const fixed = previous && `${previous.slice(0, 4)}${date.slice(4)}`
      date = fixed && fixed >= previous ? fixed : null
      dates.set(version, date)
    }
    previous = date ?? previous
  }
}

/** The newest Gateway released on or before a date, if it came out within PAIRING_DAYS of it. */
export function gatewayOn(date, dates) {
  if (!date) return null
  const limit = new Date(`${date}T00:00:00Z`).getTime() - PAIRING_DAYS * 86_400_000
  for (const version of [...dates.keys()].sort((a, b) => compareVersions(b, a))) {
    const released = dates.get(version)
    if (!released || released > date) continue
    return new Date(`${released}T00:00:00Z`).getTime() >= limit ? version : null
  }
  return null
}

export function note(provider, gateway) {
  if (!VERSION.test(provider ?? '') || !VERSION.test(gateway ?? '')) return ''
  return `Terraform Provider v${provider}, Gateway version ${gateway}`
}

// A brief network hiccup should not silently drop a release, so retry before giving up.
async function get(url, attempts = 3) {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS), redirect: 'error' })
      if (!res.ok) throw new Error(`${url} answered ${res.status}`)
      return await res.text()
    } catch (error) {
      if (attempt >= attempts) throw error
      await new Promise((resolve) => setTimeout(resolve, 2000 * attempt))
    }
  }
}

/** A file as it is at a git ref, or in the working directory when no ref is given. */
function readAt(ref, path) {
  if (!ref) return readFileSync(path, 'utf8')
  if (ref.startsWith('-')) throw new Error(`Not a git ref: ${ref}`)
  return execFileSync('git', ['show', `${ref}:${path}`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
}

/** The provider's own version, from the version file, e.g. '2.3.6'. */
function providerVersion(ref) {
  return /v(\d+\.\d+\.\d+)/.exec(readAt(ref, 'version'))?.[1] ?? null
}

async function main() {
  const ref = process.argv[2]
  const provider = providerVersion(ref)
  const sdk = goSdk(readAt(ref, 'go.mod'))
  if (!sdk) throw new Error('go.mod has no akeyless-go requirement')
  const info = JSON.parse(await get(`${GO_PROXY}${sdk.major}/@v/v${sdk.version}.info`))
  const released = String(info.Time ?? '').slice(0, 10)
  if (!DATE.test(released)) throw new Error(`No release date for Go SDK ${sdk.version}`)
  const gateway = gatewayOn(released, gatewayDates(await get(CHANGELOG_URL)))
  if (!gateway) throw new Error(`No Gateway within ${PAIRING_DAYS} days before ${released}`)
  process.stdout.write(note(provider, gateway))
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => console.error(`gateway-note: ${error.message}`))
}
