/** Relocatable, integrity-recorded production packages carried by one Desktop release. */

import { createHash } from 'node:crypto'
import { existsSync, lstatSync, readdirSync, readFile, readFileSync, statSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, relative, sep } from 'node:path'
import { promisify } from 'node:util'
import { valid } from 'semver'
import { DESKTOP_HOST_PACKAGE } from './core-package-set.ts'
import { parseDesktopRelease, type DesktopRelease } from './release.ts'

/** Descriptor at the root of the immutable Desktop resource tree. */
export const DESKTOP_RUNTIME_FILE = 'desktop-runtime.json'

/** Compact runtime header (omitting the ~20k file integrity list) for fast startup validation. */
export const DESKTOP_RUNTIME_META_FILE = 'desktop-runtime-meta.json'

/** Host-owned package available to external plugins through a directory link. */
export interface DesktopSharedPackage {
  readonly name: string
  readonly version: string
  readonly path: string
}

/** Final bytes and executable permissions of a runtime file. */
export interface DesktopRuntimeFile {
  readonly path: string
  readonly bytes: number
  readonly sha256: string
  readonly executable: boolean
}

/** One signed application's production dependency tree. */
export interface DesktopRuntimeDescriptor {
  readonly schemaVersion: 1
  readonly release: DesktopRelease
  readonly platform: NodeJS.Platform
  readonly arch: string
  readonly sharedPackages: readonly DesktopSharedPackage[]
  readonly files: readonly DesktopRuntimeFile[]
}

const PACKAGE_NAME = /^(?:@[a-z0-9][a-z0-9._~-]*\/[a-z0-9][a-z0-9._~-]*|[a-z0-9][a-z0-9._~-]*)$/u
const readRuntimeFile = promisify(readFile)

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Resolve one portable resource path without permitting traversal or absolute paths.
 * @param root - Runtime root.
 * @param path - Slash-separated relative path from durable metadata.
 * @returns Absolute resource path.
 */
export function runtimePath(root: string, path: string): string {
  if (path === '' || isAbsolute(path) || path.includes('\\') || path.includes(':')
    || path.split('/').some(part => part === '' || part === '.' || part === '..')) {
    throw new Error(`desktop runtime: invalid relative path ${JSON.stringify(path)}`)
  }
  return join(root, ...path.split('/'))
}

function runtimeFiles(root: string): { path: string; name: string }[] {
  const files: { path: string; name: string }[] = []
  const visit = (directory: string): void => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name)
      const name = relative(root, path).split(sep).join('/')
      if (name === DESKTOP_RUNTIME_FILE || name === DESKTOP_RUNTIME_META_FILE) continue
      if (entry.isDirectory()) visit(path)
      else if (entry.isFile()) files.push({ path, name })
      else throw new Error(`desktop runtime: unsupported filesystem entry ${name}`)
    }
  }
  visit(root)
  return files
}

function runtimeFile(path: string, name: string, body: Buffer): DesktopRuntimeFile {
  return { path: name, bytes: body.byteLength, sha256: createHash('sha256').update(body).digest('hex'),
    // Windows has no portable Unix executable permission bits.
    executable: process.platform !== 'win32' && (lstatSync(path).mode & 0o111) !== 0 }
}

/**
 * Inventory a materialized runtime without following links or including its descriptor.
 * @param root - Self-contained runtime directory.
 * @returns Sorted final-file inventory; executable permissions are false on Windows.
 */
export function inventoryDesktopRuntime(root: string): DesktopRuntimeFile[] {
  return runtimeFiles(root).map(({ path, name }) => runtimeFile(path, name, readFileSync(path)))
    .sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0)
}

async function inventoryRuntimeConcurrently(root: string): Promise<DesktopRuntimeFile[]> {
  const entries = runtimeFiles(root)
  const files: DesktopRuntimeFile[] = []
  const remaining = entries.values()
  let failed = false
  const workers = Array.from({ length: Math.min(8, entries.length) }, async () => {
    while (!failed) {
      const next = remaining.next()
      if (next.done) return
      const { path, name } = next.value
      try {
        files.push(runtimeFile(path, name, await readRuntimeFile(path)))
      } catch (error) {
        failed = true
        throw error
      }
    }
  })
  // Failure returns only after every outstanding file read has closed its descriptor.
  const results = await Promise.allSettled(workers)
  for (const result of results) if (result.status === 'rejected') throw result.reason
  return files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0)
}

/**
 * Seal the final runtime tree after materialization and native signing.
 * @param root - Runtime output directory.
 * @param release - Matching shell, dsh, Host, and executable versions.
 * @param sharedNames - Release-owned packages supplied to plugins.
 * @param target - Platform and architecture selected by runtime preparation.
 * @returns Descriptor written beside the production packages.
 */
export function writeDesktopRuntime(
  root: string, release: DesktopRelease, sharedNames: readonly string[],
  target: { platform: NodeJS.Platform; arch: string } = process,
): DesktopRuntimeDescriptor {
  return writeRuntimeDescriptor(root, {
    ...runtimeMetadata(root, release, sharedNames, target), files: inventoryDesktopRuntime(root),
  })
}

/**
 * Seal a materialized runtime with bounded concurrent reads, draining readers before failure returns.
 * @param root - Runtime output directory.
 * @param release - Matching shell, dsh, Host, and executable versions.
 * @param sharedNames - Release-owned packages supplied to plugins.
 * @param target - Platform and architecture selected by runtime preparation.
 * @returns Descriptor written after every final file has been inventoried.
 */
export async function writeDesktopRuntimeAsync(
  root: string, release: DesktopRelease, sharedNames: readonly string[],
  target: { platform: NodeJS.Platform; arch: string } = process,
): Promise<DesktopRuntimeDescriptor> {
  const metadata = runtimeMetadata(root, release, sharedNames, target)
  return writeRuntimeDescriptor(root, { ...metadata, files: await inventoryRuntimeConcurrently(root) })
}

function runtimeMetadata(
  root: string, release: DesktopRelease, sharedNames: readonly string[],
  target: { platform: NodeJS.Platform; arch: string },
): Omit<DesktopRuntimeDescriptor, 'files'> {
  const sharedPackages = [...new Set(sharedNames)].sort().map((name) => {
    if (!PACKAGE_NAME.test(name)) throw new Error(`desktop runtime: invalid shared package ${name}`)
    const path = `node_modules/${name}`
    const manifest: unknown = JSON.parse(readFileSync(join(runtimePath(root, path), 'package.json'), 'utf8'))
    if (!record(manifest) || manifest.name !== name || typeof manifest.version !== 'string' || valid(manifest.version) === null) {
      throw new Error(`desktop runtime: invalid shared package manifest ${name}`)
    }
    return { name, version: manifest.version, path }
  })
  return { schemaVersion: 1, release, platform: target.platform, arch: target.arch, sharedPackages }
}

function writeRuntimeDescriptor(root: string, descriptor: DesktopRuntimeDescriptor): DesktopRuntimeDescriptor {
  const serialized = `${JSON.stringify(descriptor, undefined, 2)}\n`
  writeFileSync(join(root, DESKTOP_RUNTIME_FILE), serialized)
  const meta = {
    schemaVersion: descriptor.schemaVersion,
    release: descriptor.release,
    platform: descriptor.platform,
    arch: descriptor.arch,
    sharedPackages: descriptor.sharedPackages,
    descriptorSize: Buffer.byteLength(serialized, 'utf8'),
  }
  writeFileSync(join(root, DESKTOP_RUNTIME_META_FILE), `${JSON.stringify(meta)}\n`)
  return descriptor
}

/** Options controlling whether {@link readDesktopRuntime} loads the full file-integrity list. */
export interface ReadDesktopRuntimeOptions {
  /**
   * When `false`, prefer the compact {@link DESKTOP_RUNTIME_META_FILE} (~40 KB)
   * with stat-validated memoization and return an empty `files` array instead of
   * parsing ~20,000 SHA-256 entries on every startup. Defaults to `true`.
   */
  readonly includeFiles?: boolean
}

const runtimeMetaCache = new Map<string, {
  readonly mtimeMs: number
  readonly size: number
  readonly descriptorSize: number
  readonly descriptorMtimeMs: number
  readonly value: DesktopRuntimeDescriptor
}>()

function parseDesktopRuntimeHeader(value: unknown, requireFiles: boolean): DesktopRuntimeDescriptor {
  if (!record(value) || typeof value.platform !== 'string' || typeof value.arch !== 'string'
    || !Array.isArray(value.sharedPackages) || (requireFiles && !Array.isArray(value.files))) {
    throw new Error('desktop runtime: invalid descriptor')
  }
  if (!record(value.release) || typeof value.release.version !== 'string'
    || typeof value.release.nodeVersion !== 'string' || typeof value.release.pnpmVersion !== 'string') {
    throw new Error('desktop runtime: invalid release fields')
  }
  const release = value.release as unknown as DesktopRelease
  const sharedPackages = value.sharedPackages.map((entry: unknown): DesktopSharedPackage => {
    if (!record(entry) || typeof entry.name !== 'string' || !PACKAGE_NAME.test(entry.name)
      || typeof entry.version !== 'string' || valid(entry.version) === null || entry.path !== `node_modules/${entry.name}`) {
      throw new Error('desktop runtime: invalid shared package record')
    }
    return { name: entry.name, version: entry.version, path: entry.path }
  })
  if (new Set(sharedPackages.map(entry => entry.name)).size !== sharedPackages.length) {
    throw new Error('desktop runtime: duplicate shared package')
  }
  const files = requireFiles ? (value.files as DesktopRuntimeFile[]) : []
  for (const name of ['@deepseek-ai/dsh', DESKTOP_HOST_PACKAGE]) {
    if (sharedPackages.find(entry => entry.name === name)?.version !== release.version) {
      throw new Error(`desktop runtime: missing or mismatched ${name}`)
    }
  }
  return { schemaVersion: value.schemaVersion as 1, release, platform: value.platform as NodeJS.Platform,
    arch: value.arch, sharedPackages, files }
}

/**
 * Read packaged metadata and check shared package records.
 * @param root - Current application's runtime resources.
 * @param options - Pass `{ includeFiles: false }` on startup paths that only inspect release and shared package metadata.
 * @returns Runtime metadata whose release compatibility is verified during packaging.
 */
export function readDesktopRuntime(root: string, options?: ReadDesktopRuntimeOptions): DesktopRuntimeDescriptor {
  if (options?.includeFiles === false) {
    const fullPath = join(root, DESKTOP_RUNTIME_FILE)
    const fullStat = statSync(fullPath)
    const metaPath = join(root, DESKTOP_RUNTIME_META_FILE)
    if (existsSync(metaPath)) {
      const metaStat = statSync(metaPath)
      const cached = runtimeMetaCache.get(metaPath)
      if (cached !== undefined && cached.mtimeMs === metaStat.mtimeMs && cached.size === metaStat.size
        && cached.descriptorSize === fullStat.size && cached.descriptorMtimeMs === fullStat.mtimeMs) {
        return cached.value
      }
      const raw: unknown = JSON.parse(readFileSync(metaPath, 'utf8'))
      if (record(raw) && raw.descriptorSize === fullStat.size) {
        const parsed = parseDesktopRuntimeHeader(raw, false)
        runtimeMetaCache.set(metaPath, {
          mtimeMs: metaStat.mtimeMs,
          size: metaStat.size,
          descriptorSize: fullStat.size,
          descriptorMtimeMs: fullStat.mtimeMs,
          value: parsed,
        })
        return parsed
      }
    }
    const cachedFull = runtimeMetaCache.get(fullPath)
    if (cachedFull !== undefined && cachedFull.mtimeMs === fullStat.mtimeMs && cachedFull.size === fullStat.size) {
      return cachedFull.value
    }
    const raw: unknown = JSON.parse(readFileSync(fullPath, 'utf8'))
    const parsed = parseDesktopRuntimeHeader(raw, true)
    const headerOnly: DesktopRuntimeDescriptor = { ...parsed, files: [] }
    runtimeMetaCache.set(fullPath, {
      mtimeMs: fullStat.mtimeMs,
      size: fullStat.size,
      descriptorSize: fullStat.size,
      descriptorMtimeMs: fullStat.mtimeMs,
      value: headerOnly,
    })
    return headerOnly
  }
  const value: unknown = JSON.parse(readFileSync(join(root, DESKTOP_RUNTIME_FILE), 'utf8'))
  return parseDesktopRuntimeHeader(value, true)
}

function runtimeFilesEqual(
  expected: readonly DesktopRuntimeFile[],
  actual: readonly DesktopRuntimeFile[],
  compareExecutable: boolean,
): boolean {
  if (expected.length !== actual.length) return false
  for (let i = 0; i < expected.length; i += 1) {
    const a = expected[i]
    const b = actual[i]
    if (a === undefined || b === undefined) return false
    if (a.path !== b.path || a.bytes !== b.bytes || a.sha256 !== b.sha256) return false
    if (compareExecutable && a.executable !== b.executable) return false
  }
  return true
}

/**
 * Verify every packaged runtime file against its recorded bytes and permissions at build time.
 * @param root - Materialized runtime resources.
 * @param expectedVersion - Product version the bundled runtime must declare.
 * @param target - Required execution target; defaults to the current process.
 * @returns Validated runtime descriptor.
 */
export async function verifyDesktopRuntime(
  root: string, expectedVersion: string, target: { platform: NodeJS.Platform; arch: string } = process,
): Promise<DesktopRuntimeDescriptor> {
  const descriptor = readDesktopRuntime(root)
  // readDesktopRuntime preserves the disk schema value without validating release compatibility.
  // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition
  if (descriptor.schemaVersion !== 1 || descriptor.platform !== target.platform || descriptor.arch !== target.arch) {
    throw new Error('desktop runtime: invalid descriptor or incompatible platform/architecture')
  }
  const release = parseDesktopRelease(descriptor.release)
  if (release.version !== expectedVersion) throw new Error(`desktop runtime: bundled ${release.version} is not the expected ${expectedVersion}`)
  for (const entry of descriptor.sharedPackages) {
    const manifest: unknown = JSON.parse(readFileSync(join(runtimePath(root, entry.path), 'package.json'), 'utf8'))
    if (!record(manifest) || manifest.name !== entry.name || manifest.version !== entry.version) {
      throw new Error(`desktop runtime: shared package metadata mismatch for ${entry.name}`)
    }
  }
  const actual = await inventoryRuntimeConcurrently(root)
  // Windows has no portable Unix executable permission bits.
  if (!runtimeFilesEqual(descriptor.files, actual, process.platform !== 'win32')) {
    throw new Error('desktop runtime: integrity verification failed')
  }
  return descriptor
}
