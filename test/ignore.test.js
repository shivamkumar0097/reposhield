import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createMatcher, globToRegExp, isHardIgnoredDir, isSkippedFile, parseIgnore } from '../src/ignore.js'

const matches = (pattern, path) => globToRegExp(pattern).regex.test(path)

test('glob patterns match files and directories like gitignore', () => {
  assert.equal(matches('dist', 'dist/index.js'), true)
  assert.equal(matches('dist', 'apps/web/dist/index.js'), true)
  assert.equal(matches('dist', 'src/distribute.js'), false)
  assert.equal(matches('*.log', 'logs/app.log'), true)
  assert.equal(matches('*.log', 'app.log'), true)
  assert.equal(matches('/config.json', 'config.json'), true)
  assert.equal(matches('/config.json', 'packages/config.json'), false)
  assert.equal(matches('docs/**', 'docs/a/b.md'), true)
  assert.equal(matches('src/*.js', 'src/app.js'), true)
  assert.equal(matches('src/*.js', 'src/deep/app.js'), false)
  assert.equal(matches('file?.txt', 'file1.txt'), true)
  assert.equal(matches('file?.txt', 'file10.txt'), false)
  assert.equal(matches('build/', 'build/output.js'), true)
})

test('last matching rule wins with negation', () => {
  const matcher = createMatcher([
    parseIgnore('*.env\n!keep.env\nfixtures/**\n!fixtures/keep.js'),
  ])
  assert.equal(matcher.isIgnored('local.env'), true)
  assert.equal(matcher.isIgnored('keep.env'), false)
  assert.equal(matcher.isIgnored('fixtures/data.txt'), true)
  assert.equal(matcher.isIgnored('fixtures/keep.js'), false)
  assert.equal(matcher.hasNegations, true)
})

test('comments and blank lines in ignore files are skipped', () => {
  const rules = parseIgnore('# comment\n\n   \nnode_modules\n')
  assert.equal(rules.length, 1)
})

test('hard ignored directories and skipped files', () => {
  assert.equal(isHardIgnoredDir('node_modules'), true)
  assert.equal(isHardIgnoredDir('src'), false)
  assert.equal(isSkippedFile('package-lock.json'), true)
  assert.equal(isSkippedFile('web/app.min.js'), true)
  assert.equal(isSkippedFile('web/app.map'), true)
  assert.equal(isSkippedFile('web/app.js'), false)
  assert.equal(isSkippedFile('yarn.lock'), true)
})

test('generated asset dirs and minified bundles are detected', async () => {
  const { isGeneratedAssetDir, looksMinified } = await import('../src/ignore.js')
  assert.equal(isGeneratedAssetDir('android/app/src/main/assets/public'), true)
  assert.equal(isGeneratedAssetDir('android/app/src/main/assets/public/assets/app.js'), true)
  assert.equal(isGeneratedAssetDir('ios/App/App/public/index.html'), true)
  assert.equal(isGeneratedAssetDir('android/app/src/main/java'), false)
  assert.equal(looksMinified('const a = 1\n'.repeat(200) + 'x'.repeat(1000)), false)
  assert.equal(looksMinified('x'.repeat(21000)), true)
  assert.equal(looksMinified('short'), false)
})
