export class U8x16 {
  static findByte(buf, byte, offset = 0) {
    const start = offset < 0 ? 0 : offset
    const target = byte & 0xff
    const len = buf.length
    for (let i = start; i < len; i++) {
      if (buf[i] === target) {
        return i
      }
    }
    return -1
  }
}
