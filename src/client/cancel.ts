// Out-of-band PostgreSQL CancelRequest sender using already-resolved socket endpoints.
// Zero module-level heap state.

import { connect as netConnect, type Socket } from '#net'
import { encodeCancelRequest } from '../wire/encoder.ts'

export type CancelTarget =
  | { readonly kind: 'tcp'; readonly address: string; readonly port: number }
  | { readonly kind: 'unix'; readonly path: string }

export function sendCancelRequest(
  target: CancelTarget,
  processId: number,
  secretKey: number,
  timeoutMs: number,
): Promise<void> {
  return new Promise<void>((resolve) => {
    let settled = false
    let timer: ReturnType<typeof setTimeout> | undefined = undefined
    let socket: Socket

    try {
      socket =
        target.kind === 'unix'
          ? netConnect({ path: target.path })
          : netConnect({ host: target.address, port: target.port, noDelay: true })
    } catch {
      resolve()
      return
    }

    const cleanup = (): void => {
      if (timer !== undefined) {
        clearTimeout(timer)
        timer = undefined
      }
      socket.off('connect', onConnect)
      socket.off('end', onDone)
      socket.off('close', onDone)
      socket.off('error', onError)
    }

    const finish = (): void => {
      if (settled) return
      settled = true
      cleanup()
      socket.destroy()
      resolve()
    }

    const onDone = (): void => {
      finish()
    }

    const onError = (): void => {
      finish()
    }

    const onConnect = (): void => {
      if (settled) return
      const frame = encodeCancelRequest(processId, secretKey)
      try {
        socket.cork()
        socket.write(frame, undefined, (writeErr?: Error | null) => {
          if (settled) return
          if (writeErr !== undefined && writeErr !== null) {
            finish()
            return
          }
          socket.end(undefined, undefined, () => {
            finish()
          })
        })
      } catch {
        finish()
      } finally {
        socket.uncork()
      }
    }

    if (timeoutMs > 0) {
      timer = setTimeout(finish, timeoutMs)
    }

    socket.once('connect', onConnect)
    socket.once('end', onDone)
    socket.once('close', onDone)
    socket.on('error', onError)
  })
}
