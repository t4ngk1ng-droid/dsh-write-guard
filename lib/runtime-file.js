import { randomUUID } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { withLock } from './audit.js'

/** Only a missing file represents an empty override. Never overwrite a read failure. */
export function readOverrides(file) {
  let text
  try {
    text = readFileSync(file, 'utf8')
  } catch (error) {
    if (error.code === 'ENOENT') return {}
    throw error
  }
  const parsed = JSON.parse(text)
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('runtime config must be an object')
  }
  return parsed
}

/** Serialize the whole read/modify/replace operation across profiles sharing DSH_HOME. */
export async function updateOverrides(file, update) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  return withLock(file, guard => {
    const { overrides, candidate } = update(readOverrides(file))
    const temp = file + '.' + randomUUID() + '.tmp'
    try {
      writeFileSync(temp, JSON.stringify(overrides, null, 2), { encoding: 'utf8', mode: 0o600, flag: 'wx' })
      guard()
      renameSync(temp, file)
    } catch (error) {
      if (error.code !== 'EEXIST') {
        try {
          rmSync(temp, { force: true })
        } catch {
          // Preserve the original write error.
        }
      }
      throw error
    }
    return candidate
  }, 4000)
}
