import { test } from 'node:test'
import assert from 'node:assert/strict'
import { shannonEntropy } from '../src/entropy.js'
import { atOrAbove, looksLikePlaceholder, maskLine, maskSecret, SEVERITIES } from '../src/utils.js'

test('shannonEntropy separates repeated and random-looking strings', () => {
  assert.equal(shannonEntropy(''), 0)
  assert.equal(shannonEntropy('aaaaaaaa'), 0)
  assert.ok(shannonEntropy('aB3$xY9!qwertyZ7') > 3.5)
})

test('maskSecret hides the middle of a secret', () => {
  const secret = 'abcd1234efgh5678'
  const masked = maskSecret(secret)
  assert.ok(masked.startsWith('abcd'))
  assert.ok(masked.includes('…5678'))
  assert.ok(!masked.includes('1234efgh'))
  assert.match(masked, /16 chars/)
  assert.equal(maskSecret('-----BEGIN RSA PRIVATE KEY-----'), '-----BEGIN ... PRIVATE KEY-----')
})

test('maskLine replaces every occurrence of the raw secret', () => {
  const raw = 'abcd1234efgh5678'
  const line = `const a = "${raw}", b = "${raw}"`
  const masked = maskLine(line, raw, maskSecret(raw))
  assert.ok(!masked.includes(raw))
  assert.equal((masked.match(/abcd/g) || []).length, 2)
})

test('looksLikePlaceholder rejects templates and accepts random values', () => {
  assert.equal(looksLikePlaceholder(''), true)
  assert.equal(looksLikePlaceholder('your_api_key_here'), true)
  assert.equal(looksLikePlaceholder('CHANGEME_CHANGEME'), true)
  assert.equal(looksLikePlaceholder('xxxxxxxxxxxx'), true)
  assert.equal(looksLikePlaceholder('process.env.API_KEY'), true)
  assert.equal(looksLikePlaceholder('aB3$xY9!qwertyZ7'), false)
})

test('severity ordering helpers', () => {
  assert.deepEqual(SEVERITIES, ['low', 'medium', 'high', 'critical'])
  assert.equal(atOrAbove('high', 'medium'), true)
  assert.equal(atOrAbove('medium', 'high'), false)
  assert.equal(atOrAbove('critical', 'critical'), true)
})
