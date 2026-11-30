import { spawn } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

const processes = []

function run(label, args, env = {}) {
  const child = spawn(process.execPath, args, {
    cwd: root,
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const prefix = `[${label}] `
  const pipe = (stream, target) => {
    let buffer = ''
    stream.on('data', (chunk) => {
      buffer += chunk.toString()
      const lines = buffer.split('\n')
      buffer = lines.pop() || ''
      for (const line of lines) target.write(`${prefix}${line}\n`)
    })
    stream.on('end', () => {
      if (buffer.trim()) target.write(`${prefix}${buffer}\n`)
    })
  }
  pipe(child.stdout, process.stdout)
  pipe(child.stderr, process.stderr)

  child.on('exit', (code, signal) => {
    console.log(`${prefix}exited (code ${code}, signal ${signal})`)
    stopAll(child)
  })
  processes.push(child)
  return child
}

let stopping = false
function stopAll(except) {
  if (stopping) return
  stopping = true
  for (const child of processes) {
    if (child === except) continue
    if (!child.killed) child.kill()
  }
  setTimeout(() => process.exit(0), 300).unref()
}

process.on('SIGINT', () => stopAll())
process.on('SIGTERM', () => stopAll())

run('api', ['server/src/index.js'])
run('web', ['node_modules/vite/bin/vite.js'])
