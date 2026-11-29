// PostgreSQL built-in type OID constants and scalar<->array OID mappings.
// Zero module-level heap state: scalar number constants and pure switch functions only.

// Scalar OIDs
export const OID_BOOL = 16
export const OID_BYTEA = 17
export const OID_CHAR = 18
export const OID_NAME = 19
export const OID_INT8 = 20
export const OID_INT2 = 21
export const OID_INT4 = 23
export const OID_TEXT = 25
export const OID_OID = 26
export const OID_JSON = 114
export const OID_CIDR = 650
export const OID_FLOAT4 = 700
export const OID_FLOAT8 = 701
export const OID_INET = 869
export const OID_BPCHAR = 1042
export const OID_VARCHAR = 1043
export const OID_DATE = 1082
export const OID_TIME = 1083
export const OID_TIMESTAMP = 1114
export const OID_TIMESTAMPTZ = 1184
export const OID_INTERVAL = 1186
export const OID_TIMETZ = 1266
export const OID_NUMERIC = 1700
export const OID_UUID = 2950
export const OID_JSONB = 3802

// Array OIDs
export const OID_JSON_ARRAY = 199
export const OID_CIDR_ARRAY = 651
export const OID_BOOL_ARRAY = 1000
export const OID_BYTEA_ARRAY = 1001
export const OID_INT2_ARRAY = 1005
export const OID_INT4_ARRAY = 1007
export const OID_TEXT_ARRAY = 1009
export const OID_BPCHAR_ARRAY = 1014
export const OID_VARCHAR_ARRAY = 1015
export const OID_INT8_ARRAY = 1016
export const OID_FLOAT4_ARRAY = 1021
export const OID_FLOAT8_ARRAY = 1022
export const OID_OID_ARRAY = 1028
export const OID_INET_ARRAY = 1041
export const OID_DATE_ARRAY = 1182
export const OID_TIME_ARRAY = 1183
export const OID_TIMESTAMP_ARRAY = 1115
export const OID_TIMESTAMPTZ_ARRAY = 1185
export const OID_INTERVAL_ARRAY = 1187
export const OID_NUMERIC_ARRAY = 1231
export const OID_TIMETZ_ARRAY = 1270
export const OID_UUID_ARRAY = 2951
export const OID_JSONB_ARRAY = 3807

export function elementOidOfArray(arrayOid: number): number | undefined {
  switch (arrayOid) {
    case OID_BOOL_ARRAY:
      return OID_BOOL
    case OID_BYTEA_ARRAY:
      return OID_BYTEA
    case OID_INT2_ARRAY:
      return OID_INT2
    case OID_INT4_ARRAY:
      return OID_INT4
    case OID_TEXT_ARRAY:
      return OID_TEXT
    case OID_BPCHAR_ARRAY:
      return OID_BPCHAR
    case OID_VARCHAR_ARRAY:
      return OID_VARCHAR
    case OID_INT8_ARRAY:
      return OID_INT8
    case OID_FLOAT4_ARRAY:
      return OID_FLOAT4
    case OID_FLOAT8_ARRAY:
      return OID_FLOAT8
    case OID_OID_ARRAY:
      return OID_OID
    case OID_JSON_ARRAY:
      return OID_JSON
    case OID_NUMERIC_ARRAY:
      return OID_NUMERIC
    case OID_UUID_ARRAY:
      return OID_UUID
    case OID_DATE_ARRAY:
      return OID_DATE
    case OID_TIME_ARRAY:
      return OID_TIME
    case OID_TIMESTAMP_ARRAY:
      return OID_TIMESTAMP
    case OID_TIMESTAMPTZ_ARRAY:
      return OID_TIMESTAMPTZ
    case OID_INTERVAL_ARRAY:
      return OID_INTERVAL
    case OID_TIMETZ_ARRAY:
      return OID_TIMETZ
    case OID_INET_ARRAY:
      return OID_INET
    case OID_CIDR_ARRAY:
      return OID_CIDR
    case OID_JSONB_ARRAY:
      return OID_JSONB
    default:
      return undefined
  }
}

export function arrayOidOfElement(elemOid: number): number | undefined {
  switch (elemOid) {
    case OID_BOOL:
      return OID_BOOL_ARRAY
    case OID_BYTEA:
      return OID_BYTEA_ARRAY
    case OID_INT2:
      return OID_INT2_ARRAY
    case OID_INT4:
      return OID_INT4_ARRAY
    case OID_TEXT:
      return OID_TEXT_ARRAY
    case OID_BPCHAR:
      return OID_BPCHAR_ARRAY
    case OID_VARCHAR:
      return OID_VARCHAR_ARRAY
    case OID_INT8:
      return OID_INT8_ARRAY
    case OID_FLOAT4:
      return OID_FLOAT4_ARRAY
    case OID_FLOAT8:
      return OID_FLOAT8_ARRAY
    case OID_OID:
      return OID_OID_ARRAY
    case OID_JSON:
      return OID_JSON_ARRAY
    case OID_NUMERIC:
      return OID_NUMERIC_ARRAY
    case OID_UUID:
      return OID_UUID_ARRAY
    case OID_DATE:
      return OID_DATE_ARRAY
    case OID_TIME:
      return OID_TIME_ARRAY
    case OID_TIMESTAMP:
      return OID_TIMESTAMP_ARRAY
    case OID_TIMESTAMPTZ:
      return OID_TIMESTAMPTZ_ARRAY
    case OID_INTERVAL:
      return OID_INTERVAL_ARRAY
    case OID_TIMETZ:
      return OID_TIMETZ_ARRAY
    case OID_INET:
      return OID_INET_ARRAY
    case OID_CIDR:
      return OID_CIDR_ARRAY
    case OID_JSONB:
      return OID_JSONB_ARRAY
    default:
      return undefined
  }
}
