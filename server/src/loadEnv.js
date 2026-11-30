import path from 'node:path'
import { fileURLToPath } from 'node:url'

// Optional local configuration. Missing files are expected and silent; values
// already present in the real environment always win.
const serverDir = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const rootDir = path.resolve(serverDir, '..')

for (const candidate of [path.join(rootDir, '.env'), path.join(serverDir, '.env')]) {
  try {
    process.loadEnvFile(candidate)
  } catch {
    /* no env file at this location */
  }
}
