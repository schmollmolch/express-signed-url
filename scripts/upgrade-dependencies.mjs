#!/usr/bin/env node
/**
 * Bumps every devDependency in package.json to its latest stable version
 * (the `latest` dist-tag on npm). Exact pins stay exact, caret ranges keep
 * their caret. Prints a summary of all changes; safe to run repeatedly.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const pkgPath = fileURLToPath(new URL('../package.json', import.meta.url))
const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'))

for (const [name, range] of Object.entries(pkg.devDependencies ?? {})) {
  const latest = execFileSync(
    'npm',
    ['view', name, 'version', '--registry', 'https://registry.npmjs.org'],
    { encoding: 'utf8' },
  ).trim()
  const next = range.startsWith('^') ? `^${latest}` : latest
  if (next !== range) {
    console.log(`${name}: ${range} -> ${next}`)
    pkg.devDependencies[name] = next
  }
}

writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n')
