import { readFile, writeFile, mkdir } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { resolve, dirname, join, relative } from 'node:path'
import { scanDirectory, allRules } from './scanner.js'
import { DEFAULTS, normalizeConfig } from './config.js'
import { renderPretty } from './reporters/pretty.js'
import { renderJson } from './reporters/json.js'
import { renderSarif } from './reporters/sarif.js'
import { VERSION } from './version.js'
import { atOrAbove } from './utils.js'

const FORMATS = new Set(['pretty', 'json', 'sarif'])
const LEVELS = new Set(['low', 'medium', 'high', 'critical'])

const HELP = `RepoShield v${VERSION} — catch leaked secrets and risky code before they reach GitHub.

Usage
  reposhield [path] [options]

Options
  -f, --format <pretty|json|sarif>   Output format (default: pretty)
  -o, --output <file>                Write the report to a file
      --severity <level>             Minimum severity to report: low, medium, high, critical (default: low)
      --fail-on <level|never>        Exit with code 1 when findings at or above this level exist (default: high)
      --exclude <glob>               Extra ignore pattern (repeatable, comma-separated)
      --ignore-rule <id>             Disable a rule by id (repeatable)
      --category <list>              Categories to scan: secret,code,file (default: all)
      --max-file-size <kb>           Skip files larger than this size (default: 1024)
      --staged                       Only scan files staged in git
      --config <file>                Use a specific config file instead of .reposhieldrc.json
      --no-config                    Ignore .reposhieldrc.json
      --no-color                     Disable coloured output
      --list-rules                   Print every rule and exit
  -V, --version                      Print version
  -h, --help                         Show this help

Exit codes
  0  No findings at or above the fail threshold
  1  Findings at or above the fail threshold
  2  Invalid usage or runtime error

Examples
  reposhield .
  reposhield . --format sarif --output reposhield.sarif
  reposhield . --staged --fail-on critical
  reposhield . --category secret,file --severity high
`

class UsageError extends Error {}

function parseList(value) {
  return String(value).split(',').map((item) => item.trim()).filter(Boolean)
}

function takeValue(argv, index, flag) {
  const value = argv[index + 1]
  if (value === undefined || (value.startsWith('-') && value.length > 1)) {
    throw new UsageError(`${flag} requires a value`)
  }
  return value
}

export function parseArgs(argv) {
  const options = {
    path: '.',
    format: 'pretty',
    output: null,
    severity: undefined,
    failOn: undefined,
    exclude: [],
    ignoreRules: [],
    categories: undefined,
    maxFileSize: undefined,
    staged: false,
    config: true,
    configPath: null,
    noColor: false,
    listRules: false,
    help: false,
    version: false,
  }
  const positionals = []

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    const equals = arg.startsWith('--') ? arg.indexOf('=') : -1
    const flag = equals === -1 ? arg : arg.slice(0, equals)
    const inlineValue = equals === -1 ? null : arg.slice(equals + 1)
    const valueFor = (name) => {
      if (inlineValue !== null) return inlineValue
      const value = takeValue(argv, index, name)
      index += 1
      return value
    }
    switch (flag) {
      case '-h': case '--help': options.help = true; break
      case '-V': case '--version': options.version = true; break
      case '--list-rules': options.listRules = true; break
      case '-f': case '--format': options.format = valueFor(flag); break
      case '-o': case '--output': options.output = valueFor(flag); break
      case '--severity': options.severity = valueFor(flag); break
      case '--fail-on': options.failOn = valueFor(flag); break
      case '--exclude': options.exclude.push(...parseList(valueFor(flag))); break
      case '--ignore-rule': options.ignoreRules.push(...parseList(valueFor(flag))); break
      case '--category': options.categories = parseList(valueFor(flag)); break
      case '--max-file-size': options.maxFileSize = Number(valueFor(flag)); break
      case '--staged': options.staged = true; break
      case '--config': options.configPath = valueFor(flag); break
      case '--no-config': options.config = false; break
      case '--no-color': options.noColor = true; break
      default:
        if (flag.startsWith('-') && flag !== '-') throw new UsageError(`unknown option: ${flag}`)
        positionals.push(arg)
    }
  }

  if (positionals.length > 1) throw new UsageError(`expected one path, got ${positionals.length}`)
  if (positionals.length === 1) options.path = positionals[0]
  if (!FORMATS.has(options.format)) throw new UsageError(`invalid format "${options.format}" (use pretty, json or sarif)`)
  if (options.severity !== undefined && !LEVELS.has(options.severity)) {
    throw new UsageError(`invalid severity "${options.severity}" (use low, medium, high or critical)`)
  }
  if (options.failOn !== undefined && options.failOn !== 'never' && !LEVELS.has(options.failOn)) {
    throw new UsageError(`invalid fail-on value "${options.failOn}" (use low, medium, high, critical or never)`)
  }
  if (options.categories !== undefined) {
    const invalid = options.categories.filter((category) => !['secret', 'code', 'file'].includes(category))
    if (invalid.length) throw new UsageError(`invalid category: ${invalid.join(', ')}`)
  }
  if (options.maxFileSize !== undefined && (!Number.isFinite(options.maxFileSize) || options.maxFileSize < 1)) {
    throw new UsageError('--max-file-size must be a positive number of kilobytes')
  }
  return options
}

async function loadConfig(root, options) {
  if (!options.config) return { ...DEFAULTS, exclude: [...DEFAULTS.exclude], ignoreRules: [...DEFAULTS.ignoreRules], categories: [...DEFAULTS.categories] }
  let configFile = null
  if (options.configPath) {
    configFile = resolve(options.configPath)
    if (!existsSync(configFile)) throw new UsageError(`config file not found: ${options.configPath}`)
  } else {
    const candidate = join(root, '.reposhieldrc.json')
    if (existsSync(candidate)) configFile = candidate
  }
  if (!configFile) {
    return { ...DEFAULTS, exclude: [...DEFAULTS.exclude], ignoreRules: [...DEFAULTS.ignoreRules], categories: [...DEFAULTS.categories] }
  }
  let raw
  try {
    raw = JSON.parse(await readFile(configFile, 'utf8'))
  } catch (error) {
    throw new UsageError(`could not parse ${relative(process.cwd(), configFile) || configFile}: ${error.message}`)
  }
  return normalizeConfig(raw, relative(process.cwd(), configFile) || configFile)
}

function stagedFiles(root) {
  try {
    const output = execFileSync('git', ['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z'], {
      cwd: root,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    return output.split('\0').filter(Boolean)
  } catch {
    throw new UsageError('--staged requires a git repository with staged changes')
  }
}

function renderRuleList() {
  const rows = allRules.map((rule) => [rule.severity.padEnd(8), rule.category.padEnd(6), rule.id.padEnd(28), rule.title])
  const width = Math.max(...rows.map((row) => row[2].length))
  return [
    `RepoShield v${VERSION} — ${allRules.length} rules`,
    '',
    ...rows.map(([severity, category, id, title]) => `${severity} ${category} ${id.padEnd(width)}  ${title}`),
    '',
    'Disable a rule with --ignore-rule <id> or "ignoreRules": ["<id>"] in .reposhieldrc.json.',
  ].join('\n')
}

export async function run(argv, io = { stdout: process.stdout, stderr: process.stderr }) {
  let options
  try {
    options = parseArgs(argv)
  } catch (error) {
    io.stderr.write(`reposhield: ${error.message}\nRun reposhield --help for usage.\n`)
    return 2
  }

  if (options.help) {
    io.stdout.write(HELP)
    return 0
  }
  if (options.version) {
    io.stdout.write(`${VERSION}\n`)
    return 0
  }
  if (options.listRules) {
    io.stdout.write(`${renderRuleList()}\n`)
    return 0
  }

  try {
    const root = resolve(options.path)
    if (!existsSync(root)) throw new UsageError(`path not found: ${options.path}`)
    const config = await loadConfig(root, options)
    if (options.categories) config.categories = options.categories
    if (options.severity) config.severity = options.severity
    if (options.failOn) config.failOn = options.failOn
    if (options.maxFileSize) config.maxFileSize = Math.floor(options.maxFileSize * 1024)
    config.exclude = [...config.exclude, ...options.exclude]
    config.ignoreRules = [...config.ignoreRules, ...options.ignoreRules]

    const onlyFiles = options.staged ? stagedFiles(root) : null
    const result = await scanDirectory(root, { ...config, onlyFiles })
    const failed = config.failOn !== 'never' && result.findings.some((finding) => atOrAbove(finding.severity, config.failOn))
    const report = { ...result, gate: { failOn: config.failOn, failed } }

    let text
    if (options.format === 'json') text = renderJson(report)
    else if (options.format === 'sarif') text = renderSarif(report)
    else {
      const useColor = config.color && !options.noColor && !process.env.NO_COLOR && Boolean(io.stdout.isTTY) && !options.output
      text = renderPretty(report, { color: useColor })
    }

    if (options.output) {
      const outputPath = resolve(options.output)
      await mkdir(dirname(outputPath), { recursive: true })
      await writeFile(outputPath, `${text}\n`, 'utf8')
      io.stdout.write(`Report written to ${options.output} (${result.findings.length} finding${result.findings.length === 1 ? '' : 's'})\n`)
    } else {
      io.stdout.write(`${text}\n`)
    }
    return failed ? 1 : 0
  } catch (error) {
    io.stderr.write(`reposhield: ${error.message}\n`)
    return 2
  }
}
