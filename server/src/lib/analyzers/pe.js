import { entropy } from '../bytes.js'

const MACHINE_TYPES = {
  0x014c: 'x86 (32-bit)',
  0x8664: 'x64 (64-bit)',
  0x01c0: 'ARM',
  0xaa64: 'ARM64',
  0x0200: 'Itanium',
}

const SUBSYSTEMS = {
  1: 'Native',
  2: 'Windows GUI',
  3: 'Windows Console',
  9: 'Windows CE',
  10: 'EFI application',
}

const PACKER_SECTION_NAMES = ['UPX0', 'UPX1', 'UPX2', '.aspack', '.adata', '.themida', '.vmp0', '.vmp1', '.packed', '.petite', 'MPRESS1', 'MPRESS2']

const SUSPICIOUS_IMPORTS = [
  'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'NtUnmapViewOfSection',
  'SetWindowsHookEx', 'GetAsyncKeyState', 'URLDownloadToFile', 'WinExec', 'ShellExecuteA',
  'ShellExecuteW', 'CreateProcessA', 'CreateProcessW', 'LoadLibraryA', 'LoadLibraryW',
  'GetProcAddress', 'InternetOpen', 'InternetReadFile', 'RegSetValueEx', 'CryptEncrypt',
  'IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'AdjustTokenPrivileges',
]

function readName(buffer, offset, maxLength = 64) {
  const end = buffer.indexOf(0, offset)
  if (end === -1) return ''
  return buffer.toString('latin1', offset, Math.min(end, offset + maxLength))
}

/**
 * Parses the PE headers, section table and import table of an uploaded binary.
 * No code is loaded, mapped or executed.
 */
export function analyzePe(buffer) {
  const result = {
    valid: false,
    machine: null,
    isDll: false,
    subsystem: null,
    compileTimestamp: null,
    sections: [],
    imports: { dlls: [], functions: [], suspicious: [] },
    overlayBytes: 0,
    packerHints: [],
    signed: false,
    highEntropySections: [],
    writableExecutableSections: [],
    timestampAnomaly: null,
    entryPoint: null,
  }

  if (buffer.length < 0x40) return result
  if (buffer[0] !== 0x4d || buffer[1] !== 0x5a) return result

  try {
    const peOffset = buffer.readUInt32LE(0x3c)
    if (peOffset <= 0 || peOffset + 24 > buffer.length) return result
    if (buffer.toString('latin1', peOffset, peOffset + 4) !== 'PE\u0000\u0000') return result

    const coff = peOffset + 4
    const machine = buffer.readUInt16LE(coff)
    const numberOfSections = buffer.readUInt16LE(coff + 2)
    const timestamp = buffer.readUInt32LE(coff + 4)
    const sizeOfOptionalHeader = buffer.readUInt16LE(coff + 16)
    const characteristics = buffer.readUInt16LE(coff + 18)
    const optional = coff + 20

    if (optional + sizeOfOptionalHeader > buffer.length) return result

    const magic = buffer.readUInt16LE(optional)
    const is64 = magic === 0x20b
    if (magic !== 0x10b && !is64) return result

    const entryPoint = buffer.readUInt32LE(optional + 16)
    const subsystem = buffer.readUInt16LE(optional + 68)
    const numberOfRvaAndSizes = buffer.readUInt32LE(optional + (is64 ? 108 : 92))
    const dataDirectories = optional + (is64 ? 112 : 96)

    result.valid = true
    result.machine = MACHINE_TYPES[machine] || `0x${machine.toString(16)}`
    result.isDll = (characteristics & 0x2000) !== 0
    result.subsystem = SUBSYSTEMS[subsystem] || `subsystem ${subsystem}`
    result.entryPoint = `0x${entryPoint.toString(16)}`
    result.compileTimestamp = timestamp ? new Date(timestamp * 1000).toISOString() : null

    if (timestamp) {
      const year = new Date(timestamp * 1000).getUTCFullYear()
      const now = new Date().getUTCFullYear()
      if (year < 1992 || year > now + 1) {
        result.timestampAnomaly = year < 1992
          ? `Compile timestamp is ${year}, earlier than Windows PE itself (possible timestomping).`
          : `Compile timestamp is in the future (${year}).`
      }
    }

    const sectionTable = optional + sizeOfOptionalHeader
    const maxSections = Math.min(numberOfSections, 96)
    let sectionEnd = 0
    for (let index = 0; index < maxSections; index += 1) {
      const offset = sectionTable + index * 40
      if (offset + 40 > buffer.length) break
      const name = buffer.toString('latin1', offset, offset + 8).replace(/\u0000+$/, '').trim()
      const virtualSize = buffer.readUInt32LE(offset + 8)
      const virtualAddress = buffer.readUInt32LE(offset + 12)
      const rawSize = buffer.readUInt32LE(offset + 16)
      const rawPointer = buffer.readUInt32LE(offset + 20)
      const sectionCharacteristics = buffer.readUInt32LE(offset + 36)
      const executable = Boolean(sectionCharacteristics & 0x20000000)
      const readable = Boolean(sectionCharacteristics & 0x40000000)
      const writable = Boolean(sectionCharacteristics & 0x80000000)
      const dataEnd = rawPointer + rawSize
      const sectionData = rawPointer > 0 && rawSize > 0 && dataEnd <= buffer.length
        ? buffer.subarray(rawPointer, dataEnd)
        : Buffer.alloc(0)
      const sectionEntropy = sectionData.length > 0 ? entropy(sectionData) : 0

      const section = {
        name: name || `section${index}`,
        virtualSize,
        virtualAddress,
        rawSize,
        entropy: sectionEntropy,
        executable,
        writable,
        readable,
      }
      result.sections.push(section)

      sectionEnd = Math.max(sectionEnd, rawPointer + rawSize)
      if (executable && writable) result.writableExecutableSections.push(section.name)
      if (sectionEntropy > 7.2 && rawSize > 4096) result.highEntropySections.push(section.name)
      if (PACKER_SECTION_NAMES.some((hint) => name.toLowerCase().startsWith(hint.toLowerCase()))) {
        result.packerHints.push(name)
      }
    }

    if (sectionEnd > 0 && sectionEnd < buffer.length) {
      result.overlayBytes = buffer.length - sectionEnd
    }

    if (numberOfRvaAndSizes > 4) {
      const securityDirectory = dataDirectories + 4 * 8
      if (securityDirectory + 8 <= buffer.length) {
        const certSize = buffer.readUInt32LE(securityDirectory + 4)
        result.signed = certSize > 0
      }
    }

    if (numberOfRvaAndSizes > 1) {
      const importRva = buffer.readUInt32LE(dataDirectories + 8)
      if (importRva > 0) {
        result.imports = readImports(buffer, importRva, result.sections, is64)
      }
    }
  } catch {
    return result
  }

  return result
}

function rvaToOffset(sections, rva) {
  for (const section of sections) {
    const start = section.virtualAddress
    const end = start + Math.max(section.virtualSize, section.rawSize)
    if (rva >= start && rva < end) {
      return rva - start
    }
  }
  return null
}

function readImports(buffer, importRva, sections, is64) {
  const dlls = []
  const functions = []
  const suspicious = []

  const baseOffset = rvaToOffset(sections, importRva)
  if (baseOffset === null) return { dlls, functions, suspicious }

  let cursor = baseOffset
  for (let descriptor = 0; descriptor < 64; descriptor += 1) {
    if (cursor + 20 > buffer.length) break
    const originalFirstThunk = buffer.readUInt32LE(cursor)
    const nameRva = buffer.readUInt32LE(cursor + 12)
    const firstThunk = buffer.readUInt32LE(cursor + 16)
    if (originalFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break

    const nameOffset = rvaToOffset(sections, nameRva)
    const dllName = nameOffset !== null ? readName(buffer, nameOffset, 96) : ''
    if (dllName) dlls.push(dllName)

    const thunkRva = originalFirstThunk || firstThunk
    const thunkOffset = thunkRva ? rvaToOffset(sections, thunkRva) : null
    if (thunkOffset !== null) {
      const step = is64 ? 8 : 4
      for (let index = 0; index < 120; index += 1) {
        const offset = thunkOffset + index * step
        if (offset + step > buffer.length) break
        const value = is64 ? Number(buffer.readBigUInt64LE(offset)) : buffer.readUInt32LE(offset)
        if (value === 0) break
        const ordinalFlag = is64 ? value >= 2 ** 63 : value >= 0x80000000
        if (ordinalFlag) continue
        const hintOffset = rvaToOffset(sections, value & 0x7fffffff)
        if (hintOffset === null || hintOffset + 2 > buffer.length) continue
        const functionName = readName(buffer, hintOffset + 2, 128)
        if (functionName) {
          functions.push(functionName)
          if (SUSPICIOUS_IMPORTS.includes(functionName)) suspicious.push(functionName)
        }
      }
    }
    cursor += 20
  }

  return {
    dlls: [...new Set(dlls)].slice(0, 40),
    functions: [...new Set(functions)].slice(0, 80),
    suspicious: [...new Set(suspicious)].slice(0, 25),
  }
}
