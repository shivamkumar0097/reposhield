import { readdir, readFile, stat } from 'node:fs/promises'
import { resolve, relative, join } from 'node:path'
import { shannonEntropy } from './entropy.js'
import { looksLikePlaceholder, maskSecret, maskLine, atOrAbove } from './utils.js'
import { secretRules } from './rules/secrets.js'
import { codeRules } from './rules/patterns.js'
import { fileRules } from './rules/files.js'
import { createMatcher, isGeneratedAssetDir, isHardIgnoredDir, isSkippedFile, looksMinified, parseIgnore } from './ignore.js'

export const allRules = [...secretRules, ...codeRules, ...fileRules]

const toPosix = (path) => path.split(/[\\/]/).join('/')

async function readIgnoreFile(root, name) {
  try {
    return await readFile(join(root, name), 'utf8')
  } catch {
    return ''
  }
}

function isText(buffer) {
  const sample = buffer.subarray(0, 8192)
  for (const byte of sample) {
    if (byte === 0) return false
  }
  return true
}

function isCommentLine(line) {
  const trimmed = line.trimStart()
  return trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')
    || trimmed.startsWith('#') || trimmed.startsWith('<!--') || trimmed.startsWith('-- ')
}

function createRuleState(rule) {
  const flags = rule.pattern.flags.includes('g') ? rule.pattern.flags : `${rule.pattern.flags}g`
  return { ...rule, regex: new RegExp(rule.pattern.source, flags) }
}

function collectRuleFindings({ rule, line, lineNumber, file }) {
  const matches = []
  const regex = rule.regex
  regex.lastIndex = 0
  let match
  while ((match = regex.exec(line)) !== null) {
    const raw = rule.valueGroup ? match[rule.valueGroup] : match[0]
    if (!raw) {
      if (match[0] === '') regex.lastIndex += 1
      continue
    }
    if (rule.minEntropy && shannonEntropy(raw) < rule.minEntropy) continue
    if (rule.skipPlaceholders && looksLikePlaceholder(raw)) continue
    const offset = line.indexOf(raw, match.index)
    const column = (offset === -1 ? match.index : offset) + 1
    const evidence = rule.category === 'code'
      ? line.trim().slice(0, 160)
      : maskLine(line, raw, maskSecret(raw))
    matches.push({
      ruleId: rule.id,
      title: rule.title,
      severity: rule.severity,
      category: rule.category,
      message: rule.description,
      file,
      line: lineNumber,
      column,
      evidence,
    })
    if (match[0] === '') regex.lastIndex += 1
  }
  return matches
}

function scanText({ file, lines, activeRules, seen }) {
  const findings = []
  for (const rule of activeRules) {
    if (rule.category !== 'secret' && rule.category !== 'code') continue
    if (rule.appliesTo && !rule.appliesTo.test(file)) continue
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index]
      if (!line) continue
      if (rule.skipComments && isCommentLine(line)) continue
      for (const finding of collectRuleFindings({ rule, line, lineNumber: index + 1, file })) {
        const key = `${finding.ruleId}:${finding.file}:${finding.line}:${finding.column}`
        if (seen.has(key)) continue
        seen.add(key)
        findings.push(finding)
      }
    }
  }
  return findings
}

function checkFileRules({ file, name, content, activeRules }) {
  const findings = []
  for (const rule of activeRules) {
    if (rule.category !== 'file' || !rule.test) continue
    let matched = false
    try {
      matched = rule.test({ name, path: file, content })
    } catch {
      matched = false
    }
    if (!matched) continue
    findings.push({
      ruleId: rule.id,
      title: rule.title,
      severity: rule.severity,
      category: rule.category,
      message: rule.message || rule.description,
      file,
      line: rule.line,
      column: rule.column,
      evidence: null,
    })
  }
  return findings
}

export async function scanDirectory(target, options = {}) {
  const startedAt = Date.now()
  const root = resolve(target)
  const maxFileSize = options.maxFileSize ?? 1024 * 1024
  const ignoreRules = new Set(options.ignoreRules || [])
  const categories = new Set(options.categories || ['secret', 'code', 'file'])
  const minimumSeverity = options.severity || 'low'

  const ignoreSources = await Promise.all([
    readIgnoreFile(root, '.gitignore'),
    readIgnoreFile(root, '.reposhieldignore'),
  ])
  const ignoreRuleSets = ignoreSources.map((content) => parseIgnore(content))
  for (const pattern of options.exclude || []) {
    ignoreRuleSets.push(parseIgnore(pattern))
  }
  const matcher = createMatcher(ignoreRuleSets)

  const activeRules = allRules
    .filter((rule) => categories.has(rule.category))
    .filter((rule) => !ignoreRules.has(rule.id))
    .filter((rule) => atOrAbove(rule.severity, minimumSeverity))
    .map((rule) => (rule.pattern ? createRuleState(rule) : rule))

  const stagedFilter = options.onlyFiles ? new Set([...options.onlyFiles].map(toPosix)) : null

  const files = []
  async function walk(directory) {
    let entries
    try {
      entries = await readdir(directory, { withFileTypes: true })
    } catch {
      return
    }
    for (const entry of entries) {
      const absolute = join(directory, entry.name)
      const relativePath = toPosix(relative(root, absolute))
      if (entry.isDirectory()) {
        if (isHardIgnoredDir(entry.name)) continue
        if (isGeneratedAssetDir(relativePath)) continue
        if (matcher.isIgnored(relativePath) && !matcher.hasNegations) continue
        if (stagedFilter) {
          const hasStagedChild = [...stagedFilter].some((file) => file.startsWith(`${relativePath}/`))
          if (!hasStagedChild) continue
        }
        await walk(absolute)
      } else if (entry.isFile()) {
        if (stagedFilter && !stagedFilter.has(relativePath)) continue
        if (matcher.isIgnored(relativePath)) continue
        if (isSkippedFile(relativePath)) continue
        files.push({ absolute, relativePath })
      }
    }
  }
  await walk(root)
  files.sort((a, b) => a.relativePath.localeCompare(b.relativePath))

  const findings = []
  const seen = new Set()
  let filesScanned = 0
  let filesSkipped = 0

  for (const file of files) {
    let info
    try {
      info = await stat(file.absolute)
    } catch {
      filesSkipped += 1
      continue
    }
    if (info.size === 0) {
      filesSkipped += 1
      continue
    }
    if (info.size > maxFileSize) {
      filesSkipped += 1
      continue
    }
    let buffer
    try {
      buffer = await readFile(file.absolute)
    } catch {
      filesSkipped += 1
      continue
    }
    if (!isText(buffer)) {
      filesSkipped += 1
      continue
    }
    const content = buffer.toString('utf8')
    if (looksMinified(content)) {
      filesSkipped += 1
      continue
    }
    filesScanned += 1
    const lines = content.split(/\r?\n/)
    const name = file.relativePath.split('/').pop()

    for (const finding of checkFileRules({ file: file.relativePath, name, content, activeRules })) {
      findings.push(finding)
    }
    for (const finding of scanText({ file: file.relativePath, lines, activeRules, seen })) {
      findings.push(finding)
    }
  }

  findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column || a.ruleId.localeCompare(b.ruleId))

  const summary = { total: findings.length, bySeverity: { critical: 0, high: 0, medium: 0, low: 0 }, byCategory: { secret: 0, code: 0, file: 0 } }
  for (const finding of findings) {
    summary.bySeverity[finding.severity] += 1
    summary.byCategory[finding.category] += 1
  }

  return {
    root,
    filesScanned,
    filesSkipped,
    filesMatched: files.length,
    findings,
    summary,
    durationMs: Date.now() - startedAt,
  }
}
