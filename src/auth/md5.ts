import { Buffer } from '#buffer'
import { createHash } from '#crypto'
import { PG_ERR_AUTH_FAILED, pgConnectionError } from '../errors.ts'

export function computeMd5PasswordResponse(
  username: string,
  password: string,
  salt: Uint8Array,
): string {
  if (salt.length !== 4) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      `PostgreSQL MD5 salt must be 4 bytes (got ${salt.length})`,
    )
  }
  const innerHex = createHash('md5')
    .update(Buffer.from(password + username, 'utf8'))
    .digest('hex')
  const outerHex = createHash('md5')
    .update(Buffer.from(innerHex, 'utf8'))
    .update(salt)
    .digest('hex')
  return `md5${outerHex}`
}
