export class U8x16 {
  static findByte(buf, byteOffset, byte) {
    if (!Number.isInteger(byteOffset) || byteOffset < 0 || byteOffset > buf.length) {
      throw new RangeError(`U8x16.findByte: byteOffset ${byteOffset} out of range 0..${buf.length}`)
    }
    const target = byte & 0xff
    const len = buf.length
    for (let i = byteOffset; i < len; i++) {
      if (buf[i] === target) {
        return i
      }
    }
    return -1
  }
}
