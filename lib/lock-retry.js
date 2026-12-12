// Windows can briefly report access errors while a previous lock is being
// removed. Only retry lock operations, never replay a protected write.
export function transientLockError(error) {
  return process.platform === 'win32' && ['EPERM', 'EACCES', 'EBUSY'].includes(error?.code)
}

// Use a monotonic deadline even if the wall clock is corrected. Bound retries
// of a persistent permissions error separately from normal contention.
export function lockWait(timeoutMs, message) {
  const deadline = performance.now() + timeoutMs
  let transientUntil
  let delay = 2
  return error => {
    const now = performance.now()
    if (error.code === 'EEXIST') {
      transientUntil = undefined
      if (now >= deadline) throw Object.assign(new Error(message), { code: 'ETIMEDOUT' })
    } else {
      transientUntil ??= Math.min(deadline, now + 100)
      if (!transientLockError(error) || now >= transientUntil) throw error
    }
    const wait = Math.min((transientUntil ?? deadline) - now, 1 + Math.random() * delay)
    delay = Math.min(12, delay * 2)
    return wait
  }
}
