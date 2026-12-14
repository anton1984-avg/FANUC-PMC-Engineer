/**
 * FANUC PMC ENGINEER - DeepSeek Harness bridge.
 *
 * The plugin is deliberately thin: it registers the engineering tools of the
 * local Python engine (`fanuc_engine`) and forwards each call as one
 * `python -m fanuc_engine.cli call --tool <name>` process with a UTF-8 JSON
 * payload on stdin. All FANUC knowledge, file access and edits live in the
 * engine, so the model can never bypass the engineering core with raw file
 * writes.
 *
 * @module @local/fanuc-pmc-engineer
 */

import { spawn } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { delimiter, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const name = 'fanuc-pmc-engineer'
export const inject = ['tools']

const HERE = dirname(fileURLToPath(import.meta.url))
const READ_ONLY_TOOLS = new Set(['engine_health', 'project_info', 'detect_controller'])
const MAX_RENDER_CHARS = 6000

/**
 * Resolve the Python engine directory from plugin config, environment, or the
 * bundle layout used in this repository.
 * @param {Record<string, unknown>} config - Loader row config.
 * @returns {string}
 */
function resolveEngineRoot(config) {
  const candidates = []
  if (typeof config.engineRoot === 'string' && config.engineRoot.trim()) candidates.push(resolve(config.engineRoot))
  if (process.env.FANUC_ENGINE_ROOT) candidates.push(resolve(process.env.FANUC_ENGINE_ROOT))
  candidates.push(resolve(HERE, '..', 'engine'))
  candidates.push(resolve(HERE, 'engine'))
  for (const candidate of candidates) {
    if (existsSync(join(candidate, 'fanuc_engine', 'cli.py'))) return candidate
  }
  throw new Error(
    `FANUC PMC ENGINEER: Python engine not found. Set engineRoot in the plugin config. Checked: ${candidates.join(', ')}`,
  )
}

/**
 * Build the child environment: the engine home and PYTHONPATH must not leak
 * from the Host process, but everything else (PATH, SystemRoot, ...) must.
 * @param {string} engineRoot - resolver result.
 * @param {Record<string, unknown>} config - Loader row config.
 * @returns {NodeJS.ProcessEnv}
 */
function buildEnv(engineRoot, config) {
  const env = { ...process.env }
  const existing = env.PYTHONPATH ? env.PYTHONPATH.split(delimiter).filter(Boolean) : []
  env.PYTHONPATH = [engineRoot, ...existing.filter(entry => entry !== engineRoot)].join(delimiter)
  env.PYTHONUTF8 = '1'
  if (typeof config.homeDir === 'string' && config.homeDir.trim()) env.FANUC_ENGINE_HOME = config.homeDir.trim()
  if (typeof config.ladder3Exe === 'string' && config.ladder3Exe.trim()) env.FANUC_LADDER3_EXE = config.ladder3Exe.trim()
  return env
}

/**
 * Run one engine tool call to completion.
 * @param {object} options
 * @param {string} options.python - Python executable.
 * @param {string} options.engineRoot - Engine package directory.
 * @param {NodeJS.ProcessEnv} options.env - Child environment.
 * @param {string} options.tool - Tool name.
 * @param {object} options.args - Model arguments.
 * @param {number} options.timeoutMs - Hard timeout for the child process.
 * @param {string} options.cwd - Session working directory for relative paths.
 * @param {AbortSignal | undefined} options.signal - Host cancellation.
 * @param {string | undefined} options.callId - Tool call id for the log.
 * @returns {Promise<object>}
 */
function runEngine({ python, engineRoot, env, tool, args, timeoutMs, cwd, signal, callId }) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(python, ['-m', 'fanuc_engine.cli', 'call', '--tool', tool], {
      cwd: engineRoot,
      env,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    let timedOut = false
    let aborted = false

    const onAbort = () => {
      aborted = true
      child.kill()
    }
    if (signal) {
      if (signal.aborted) onAbort()
      else signal.addEventListener('abort', onAbort, { once: true })
    }

    const timer = setTimeout(() => {
      timedOut = true
      child.kill()
    }, Math.max(1000, timeoutMs))

    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })

    child.on('error', error => {
      clearTimeout(timer)
      if (signal) signal.removeEventListener('abort', onAbort)
      rejectPromise(new Error(`FANUC engine could not start (${python}): ${error.message}`))
    })

    child.on('close', exitCode => {
      clearTimeout(timer)
      if (signal) signal.removeEventListener('abort', onAbort)
      if (aborted) {
        rejectPromise(new Error(`FANUC tool ${tool} was cancelled`))
        return
      }
      if (timedOut) {
        rejectPromise(new Error(`FANUC tool ${tool} timed out after ${timeoutMs} ms`))
        return
      }
      const lines = stdout.split(/\r?\n/).map(line => line.trim()).filter(Boolean)
      const last = lines.length > 0 ? lines[lines.length - 1] : ''
      let payload
      try {
        payload = JSON.parse(last)
      } catch {
        rejectPromise(
          new Error(
            `FANUC engine returned no JSON (exit ${exitCode}). stderr: ${stderr.slice(-1500) || '(empty)'}`,
          ),
        )
        return
      }
      if (!payload || payload.ok !== true) {
        const error = (payload && payload.error) || {}
        const code = error.code || 'ENGINE_ERROR'
        const hint = error.hint ? `\nHint: ${error.hint}` : ''
        const details = error.details ? `\nDetails: ${JSON.stringify(error.details).slice(0, 1500)}` : ''
        rejectPromise(new Error(`${code}: ${error.message || 'unknown engine failure'}${hint}${details}`))
        return
      }
      if (callId) payload.call_id = callId
      resolvePromise(payload)
    })

    const request = JSON.stringify({
      args: args || {},
      cwd: cwd || process.cwd(),
      call_id: callId || null,
    })
    child.stdin.end(Buffer.from(request, 'utf8'))
  })
}

/**
 * Render a bounded text result for the model.
 * @param {object} payload - Engine envelope.
 * @returns {Array<{type: string, text: string}>}
 */
function renderPayload(payload) {
  const lines = [String(payload.summary || 'FANUC engine result')]
  if (Array.isArray(payload.warnings) && payload.warnings.length > 0) {
    lines.push('Warnings:')
    for (const warning of payload.warnings.slice(0, 20)) lines.push(`- ${warning}`)
  }
  let json = ''
  try {
    json = JSON.stringify(payload.data === undefined ? {} : payload.data, null, 1)
  } catch {
    json = '"(unserializable data)"'
  }
  if (json.length > MAX_RENDER_CHARS) {
    json = `${json.slice(0, MAX_RENDER_CHARS)}\n... truncated (${json.length - MAX_RENDER_CHARS} more characters)`
  }
  lines.push('Data:', json)
  return [{ type: 'text', text: lines.join('\n') }]
}

/**
 * Register the catalog's implemented tools.
 * @param {import('@deepseek-ai/cordis').Context} ctx - Registrant context.
 * @param {Record<string, unknown>} config - Loader row config.
 */
export function apply(ctx, config = {}) {
  const engineRoot = resolveEngineRoot(config)
  const python = typeof config.pythonCommand === 'string' && config.pythonCommand.trim()
    ? config.pythonCommand.trim()
    : 'python'
  const env = buildEnv(engineRoot, config)
  const catalogPath = join(HERE, 'tools.json')
  const catalog = JSON.parse(readFileSync(catalogPath, 'utf8'))
  const ready = catalog.tools.filter(tool => tool.status === 'ready')
  if (ready.length === 0) throw new Error('FANUC PMC ENGINEER: tools.json contains no ready tools')

  const sessionCwd = () => {
    const service = ctx.get('workingDirectory')
    const fallback = process.cwd()
    return service && typeof service.defaultDirectory === 'string' ? service.defaultDirectory : fallback
  }

  ctx.effect(() => {
    const disposers = []
    for (const tool of ready) {
      const definition = {
        name: tool.name,
        description: tool.description,
        parameters: tool.parameters || { type: 'object', properties: {}, additionalProperties: true },
        output: {
          schema: { type: 'object', properties: {}, additionalProperties: true },
          render: (_args, value) => renderPayload(value),
        },
        timeoutMs: typeof tool.timeout_ms === 'number' ? tool.timeout_ms : 120000,
        isConcurrencySafe: () => READ_ONLY_TOOLS.has(tool.name),
        async execute(args, exec) {
          const payload = await runEngine({
            python,
            engineRoot,
            env,
            tool: tool.name,
            args,
            timeoutMs: typeof tool.timeout_ms === 'number' ? tool.timeout_ms : 120000,
            cwd: sessionCwd(),
            signal: exec.signal,
            callId: exec.callId ? String(exec.callId) : undefined,
          })
          return payload
        },
      }
      disposers.push(ctx.tools.register(definition))
    }
    return () => {
      for (const dispose of disposers) {
        try {
          dispose()
        } catch {
          // Disposal is best-effort; the registry owns the removal.
        }
      }
    }
  })
}
