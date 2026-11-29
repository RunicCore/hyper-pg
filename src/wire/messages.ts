import type { PgDiagnosticFields } from '../errors.ts'

export type PgFormatCode = 0 | 1

export type PgTxStatus = 'I' | 'T' | 'E'

export interface PgFieldDescription {
  readonly name: string
  readonly tableOid: number
  readonly columnAttr: number
  readonly typeOid: number
  readonly typeSize: number
  readonly typeModifier: number
  readonly format: PgFormatCode
}

export type BackendMessage =
  | { readonly kind: 'AuthenticationOk' }
  | { readonly kind: 'AuthenticationCleartextPassword' }
  | { readonly kind: 'AuthenticationMD5Password'; readonly salt: Uint8Array }
  | { readonly kind: 'AuthenticationSASL'; readonly mechanisms: readonly string[] }
  | { readonly kind: 'AuthenticationSASLContinue'; readonly data: Uint8Array }
  | { readonly kind: 'AuthenticationSASLFinal'; readonly data: Uint8Array }
  | { readonly kind: 'AuthenticationUnsupported'; readonly authType: number }
  | { readonly kind: 'BackendKeyData'; readonly processId: number; readonly secretKey: number }
  | { readonly kind: 'ParameterStatus'; readonly name: string; readonly value: string }
  | { readonly kind: 'ReadyForQuery'; readonly txStatus: PgTxStatus }
  | { readonly kind: 'RowDescription'; readonly fields: readonly PgFieldDescription[] }
  | { readonly kind: 'ParameterDescription'; readonly oids: readonly number[] }
  | { readonly kind: 'DataRow'; readonly columns: readonly (Uint8Array | null)[] }
  | { readonly kind: 'CommandComplete'; readonly tag: string }
  | { readonly kind: 'EmptyQueryResponse' }
  | { readonly kind: 'ParseComplete' }
  | { readonly kind: 'BindComplete' }
  | { readonly kind: 'CloseComplete' }
  | { readonly kind: 'NoData' }
  | { readonly kind: 'PortalSuspended' }
  | { readonly kind: 'ErrorResponse'; readonly fields: PgDiagnosticFields }
  | { readonly kind: 'NoticeResponse'; readonly fields: PgDiagnosticFields }
  | {
      readonly kind: 'NotificationResponse'
      readonly processId: number
      readonly channel: string
      readonly payload: string
    }
  | {
      readonly kind: 'NegotiateProtocolVersion'
      readonly newestMinorVersion: number
      readonly unrecognizedOptions: readonly string[]
    }
  | {
      readonly kind: 'CopyInResponse'
      readonly overallFormat: PgFormatCode
      readonly columnFormats: readonly PgFormatCode[]
    }
  | {
      readonly kind: 'CopyOutResponse'
      readonly overallFormat: PgFormatCode
      readonly columnFormats: readonly PgFormatCode[]
    }
  | {
      readonly kind: 'CopyBothResponse'
      readonly overallFormat: PgFormatCode
      readonly columnFormats: readonly PgFormatCode[]
    }
  | { readonly kind: 'CopyData'; readonly data: Uint8Array }
  | { readonly kind: 'CopyDone' }
