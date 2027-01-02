import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import { Readable, Transform } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import zlib from 'node:zlib';
import {
  assertSupportedDecompressedGzipPayload,
  createTarFrameValidatorTransform,
} from '../format.js';
import { createPlainSqlRestoreGuard } from './plain-sql-guard.js';
import { ExecResult, TimeoutError, buildSanitizedDockerEnv, clampTimeoutMs } from './process.js';
import { MAX_HEADER_SCAN_CHARS } from './stderr-redaction.js';

export async function finishHashFromHandle(
  fh: fsp.FileHandle,
  hash: crypto.Hash,
  startOffset: number,
): Promise<{ sha256: string; sizeBytes: number }> {
  const buf = Buffer.allocUnsafe(64 * 1024);
  let offset = startOffset;
  while (true) {
    const { bytesRead } = await fh.read(buf, 0, buf.length, offset);
    if (bytesRead === 0) {
      break;
    }
    hash.update(buf.subarray(0, bytesRead));
    offset += bytesRead;
  }
  return {
    sha256: hash.digest('hex'),
    sizeBytes: offset,
  };
}

function createNonClosingHandleReadStream(
  fh: fsp.FileHandle,
  chunkSize = 64 * 1024,
): { stream: Readable; waitIdle: () => Promise<void> } {
  let offset = 0;
  let reading = false;
  let destroyed = false;
  let pendingRead: Promise<void> = Promise.resolve();

  const stream = new Readable({
    highWaterMark: chunkSize,
    read(size) {
      if (reading || destroyed) {
        return;
      }
      reading = true;
      const toRead = Math.max(1024, Math.min(size || chunkSize, chunkSize));
      const buf = Buffer.allocUnsafe(toRead);
      pendingRead = fh
        .read(buf, 0, toRead, offset)
        .then(({ bytesRead }) => {
          reading = false;
          if (destroyed) {
            return;
          }
          if (bytesRead === 0) {
            this.push(null);
            return;
          }
          offset += bytesRead;
          this.push(buf.subarray(0, bytesRead));
        })
        .catch((err: unknown) => {
          reading = false;
          if (!destroyed) {
            this.destroy(err instanceof Error ? err : new Error(String(err)));
          }
        });
    },
    destroy(err, callback) {
      destroyed = true;
      callback(err);
    },
  });

  return {
    stream,
    waitIdle: () => pendingRead,
  };
}

export const DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES = 10 * 1024 * 1024 * 1024;
export const DEFAULT_MAX_GZIP_EXPANSION_RATIO = 100;
export const DEFAULT_MIN_GZIP_RATIO_CHECK_BYTES = 16 * 1024 * 1024;

/**
 * Streams bytes from an already-open FileHandle into a writable sink while
 * computing the exact SHA-256 and byte length of the streamed bytes, closing
 * any TOCTOU window between hashing and consuming the backup file. If the sink
 * aborts early (e.g. EPIPE on SQL syntax error), the remaining bytes of the
 * same open FileHandle are hashed via pread so failure reports still record
 * the complete file digest.
 */
export async function streamHandleWithSha256(
  fh: fsp.FileHandle,
  destination: NodeJS.WritableStream,
  options?: {
    gzipped?: boolean;
    validateTarFrames?: boolean;
    maxDecompressedBytes?: number;
    maxExpansionRatio?: number;
    minRatioCheckBytes?: number;
    eofPrefix?: Buffer;
    eofTrailer?: Buffer | ((hasPendingSqlStatement: boolean) => Buffer);
    plainSqlGuard?: { supersedePgDumpRestrict: boolean };
    onError?: (err: Error) => void;
  },
): Promise<{
  abort: () => void;
  getOutputBytes: () => number;
  isCompleted: () => boolean;
  finalize: () => Promise<{ sha256: string; sizeBytes: number }>;
}> {
  const hash = crypto.createHash('sha256');
  let bytesHashed = 0;
  let outputBytes = 0;
  let hashStreamFinished = false;
  let streamCompletedCleanly = false;
  let stopped = false;
  let errorReported = false;

  const maxDecompressedBytes =
    options?.maxDecompressedBytes ?? DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES;
  const maxExpansionRatio = options?.maxExpansionRatio ?? DEFAULT_MAX_GZIP_EXPANSION_RATIO;
  const minRatioCheckBytes = options?.minRatioCheckBytes ?? DEFAULT_MIN_GZIP_RATIO_CHECK_BYTES;

  const { stream: fileStream, waitIdle } = createNonClosingHandleReadStream(fh);
  const gunzipStream = options?.gzipped ? zlib.createGunzip({ chunkSize: 64 * 1024 }) : null;
  const sqlGuard = options?.plainSqlGuard
    ? createPlainSqlRestoreGuard({
        supersedePgDumpRestrict: options.plainSqlGuard.supersedePgDumpRestrict,
        eofPrefix: options.eofPrefix,
        eofTrailer: options.eofTrailer,
        onComplete: () => {
          if (!stopped && !errorReported && hashStreamFinished) {
            streamCompletedCleanly = true;
          }
        },
      })
    : null;
  const tarValidator =
    options?.validateTarFrames && !gunzipStream && !sqlGuard
      ? createTarFrameValidatorTransform({
          onValidatedEof: () => {
            if (!stopped && !errorReported && hashStreamFinished) {
              streamCompletedCleanly = true;
            }
          },
        })
      : null;
  const hashingTap = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      if (stopped) {
        callback();
        return;
      }
      hash.update(chunk);
      bytesHashed += chunk.length;
      if (!options?.gzipped) {
        outputBytes += chunk.length;
      }
      callback(null, chunk);
    },
    flush(callback) {
      if (!stopped && !errorReported) {
        hashStreamFinished = true;
        if (!gunzipStream && !sqlGuard && !tarValidator) {
          streamCompletedCleanly = true;
          if (options?.eofTrailer && outputBytes > 0) {
            const trailerBuf =
              typeof options.eofTrailer === 'function'
                ? options.eofTrailer(true)
                : options.eofTrailer;
            this.push(trailerBuf);
          }
        }
      }
      callback();
    },
  });

  // For gzipped streams, inspect up to the first 512 decompressed bytes before
  // forwarding to psql so binary archives (PGDMP/tar with full 512-byte header checksum/nested gzip)
  // and 0-byte decompressed payloads never reach psql or emit a false PASS, and enforce
  // bounded decompressed output + extreme expansion-ratio circuit breaking against
  // gzip decompression bombs.
  let gzipGuard: Transform | null = null;
  if (gunzipStream) {
    const GZIP_HEAD_INSPECT_BYTES = 512;
    let inspectedHeader = false;
    const headChunks: Buffer[] = [];
    let headLen = 0;

    gzipGuard = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        if (stopped) {
          callback();
          return;
        }
        outputBytes += chunk.length;
        if (outputBytes > maxDecompressedBytes) {
          stopped = true;
          callback(
            new Error(
              `Gzip decompression aborted: decompressed payload exceeded safety limit of ${maxDecompressedBytes} bytes`,
            ),
          );
          return;
        }
        if (outputBytes >= minRatioCheckBytes) {
          const compressedSoFar = Math.max(1, bytesHashed);
          const ratio = outputBytes / compressedSoFar;
          if (ratio > maxExpansionRatio) {
            stopped = true;
            callback(
              new Error(
                `Gzip decompression aborted: expansion ratio (${Math.round(ratio)}x at ${outputBytes} bytes) exceeded safety threshold (${maxExpansionRatio}x)`,
              ),
            );
            return;
          }
        }
        if (inspectedHeader) {
          callback(null, chunk);
          return;
        }
        headChunks.push(chunk);
        headLen += chunk.length;
        if (headLen >= GZIP_HEAD_INSPECT_BYTES) {
          const combined = Buffer.concat(headChunks);
          headChunks.length = 0;
          try {
            assertSupportedDecompressedGzipPayload(combined);
          } catch (err) {
            stopped = true;
            callback(err instanceof Error ? err : new Error(String(err)));
            return;
          }
          inspectedHeader = true;
          callback(null, combined);
          return;
        }
        callback();
      },
      flush(callback) {
        if (stopped) {
          callback();
          return;
        }
        if (outputBytes === 0) {
          stopped = true;
          callback(new Error('Gzipped SQL backup decompressed to 0 bytes (empty payload)'));
          return;
        }
        if (!inspectedHeader && headChunks.length > 0) {
          const combined = Buffer.concat(headChunks);
          headChunks.length = 0;
          try {
            assertSupportedDecompressedGzipPayload(combined);
          } catch (err) {
            stopped = true;
            callback(err instanceof Error ? err : new Error(String(err)));
            return;
          }
          inspectedHeader = true;
          this.push(combined);
        }
        // Fail closed if Node zlib.createGunzip() ended early before consuming every
        // hashed compressed byte (e.g. trailing 0x00 bytes or a corrupted second member).
        if (!hashStreamFinished || bytesHashed <= 0 || gunzipStream.bytesWritten !== bytesHashed) {
          stopped = true;
          callback(
            new Error(
              `Gzip decompression integrity error: decompressor stopped after consuming ${gunzipStream.bytesWritten} of ${bytesHashed} compressed bytes (trailing zero-padding corruption, trailing garbage, or corrupted multi-member stream)`,
            ),
          );
          return;
        }
        if (!stopped && !errorReported && hashStreamFinished && !sqlGuard) {
          streamCompletedCleanly = true;
          if (options?.eofTrailer && outputBytes > 0) {
            const trailerBuf =
              typeof options.eofTrailer === 'function'
                ? options.eofTrailer(true)
                : options.eofTrailer;
            this.push(trailerBuf);
          }
        }
        callback();
      },
    });
  }

  const abort = () => {
    stopped = true;
    fileStream.unpipe();
    hashingTap.unpipe();
    if (gunzipStream) {
      gunzipStream.unpipe();
    }
    if (gzipGuard) {
      gzipGuard.unpipe();
    }
    if (sqlGuard) {
      sqlGuard.unpipe();
    }
    if (tarValidator) {
      tarValidator.unpipe();
    }
    fileStream.destroy();
    hashingTap.destroy();
    if (gunzipStream) {
      gunzipStream.destroy();
    }
    if (gzipGuard) {
      gzipGuard.destroy();
    }
    if (sqlGuard) {
      sqlGuard.destroy();
    }
    if (tarValidator) {
      tarValidator.destroy();
    }
  };

  const reportError = (err: Error) => {
    streamCompletedCleanly = false;
    abort();
    if (!errorReported) {
      errorReported = true;
      options?.onError?.(err);
    }
  };

  fileStream.on('error', (err) => {
    reportError(err);
  });

  hashingTap.on('error', (err) => {
    reportError(err);
  });

  if (sqlGuard) {
    sqlGuard.on('error', (err) => {
      reportError(err);
    });
  }

  if (gunzipStream && gzipGuard) {
    gunzipStream.on('error', (err) => {
      reportError(new Error(`Failed to decompress gzipped SQL backup: ${err.message}`));
    });
    gzipGuard.on('error', (err) => {
      reportError(err);
    });
    if (sqlGuard) {
      fileStream.pipe(hashingTap).pipe(gunzipStream).pipe(gzipGuard).pipe(sqlGuard).pipe(destination);
    } else {
      fileStream.pipe(hashingTap).pipe(gunzipStream).pipe(gzipGuard).pipe(destination);
    }
  } else if (sqlGuard) {
    fileStream.pipe(hashingTap).pipe(sqlGuard).pipe(destination);
  } else if (tarValidator) {
    tarValidator.on('error', (err) => {
      reportError(err);
    });
    fileStream.pipe(hashingTap).pipe(tarValidator).pipe(destination);
  } else {
    fileStream.pipe(hashingTap).pipe(destination);
  }

  return {
    abort,
    getOutputBytes: () => outputBytes,
    isCompleted: () => streamCompletedCleanly,
    finalize: async () => {
      await waitIdle();
      if (hashStreamFinished) {
        return {
          sha256: hash.digest('hex'),
          sizeBytes: bytesHashed,
        };
      }
      stopped = true;
      return finishHashFromHandle(fh, hash, bytesHashed);
    },
  };
}

export function formatExpectedEofSentinelLine(eofSentinel: string): string {
  return `${eofSentinel} 1`;
}

export function buildPlainSqlEofTrailer(
  eofSentinel: string,
  options?: { flushPendingStatement?: boolean },
): Buffer {
  const flushPrefix = options?.flushPendingStatement === false ? '\n' : '\n;\n';
  return Buffer.from(
    `${flushPrefix}DISCARD ALL;\n\\echo ${eofSentinel} :ON_ERROR_STOP\n`,
    'utf8',
  );
}

const PSQL_RAW_STDERR_ERROR_LINE_RE =
  /^(?:(?:ERROR|FATAL|PANIC):|psql:(?:[^\r\n:]{0,256}:\d+:)?\s{0,16}(?:ERROR|FATAL|PANIC|error):)/;

/**
 * Detects top-level or `psql:`-prefixed PostgreSQL `ERROR:`, `FATAL:`, `PANIC:`,
 * or `psql: ... error:` diagnostic lines on raw stderr. Evaluated per-line during
 * streaming so 2 MiB stderr buffer truncation cannot mask errors on exit-0 restores.
 */
export function isPsqlRawStderrErrorLine(line: string): boolean {
  return PSQL_RAW_STDERR_ERROR_LINE_RE.test(line.slice(0, MAX_HEADER_SCAN_CHARS));
}

export function hasTrailingEofSentinel(stdoutTail: string, sentinel: string): boolean {
  const lines = stdoutTail.replace(/\r\n?/g, '\n').split('\n');
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i] ?? '';
    if (line.length === 0) {
      continue;
    }
    return line === sentinel;
  }
  return false;
}

const MAX_STREAM_STDOUT_TAIL_BYTES = 64 * 1024;

export async function streamHandleToDocker(
  fh: fsp.FileHandle,
  dockerArgs: string[],
  options: {
    env?: NodeJS.ProcessEnv;
    gzipped: boolean;
    validateTarFrames?: boolean;
    eofPrefix?: Buffer;
    eofTrailer?: Buffer | ((hasPendingSqlStatement: boolean) => Buffer);
    expectedEofLine?: string;
    plainSqlGuard?: { supersedePgDumpRestrict: boolean };
    failOnStderrPgError?: boolean;
    timeoutMs: number;
    timeoutLabel: string;
  },
): Promise<ExecResult & { sha256: string; sizeBytes: number; outputBytes: number }> {
  if (options.timeoutMs <= 0) {
    throw new TimeoutError(`${options.timeoutLabel} exceeded remaining timeout budget`);
  }

  return new Promise((resolve, reject) => {
    const child = spawn('docker', dockerArgs, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: buildSanitizedDockerEnv(options.env),
    });

    // Bounded rolling tail buffer so arbitrarily large psql stdout cannot OOM or drop the trailing EOF sentinel.
    const stdoutTailChunks: Buffer[] = [];
    let stdoutTailBytes = 0;
    const stderrChunks: Buffer[] = [];
    let stderrBytes = 0;
    let stderrTruncated = false;
    let rawStderrHadPgError = false;
    let rawStderrLineHead = '';
    let rawStderrLineCapped = false;
    const stderrLineDecoder = new StringDecoder('utf8');
    let timedOut = false;
    let streamError: Error | null = null;
    let stdinBrokenPipe = false;
    const maxCapture = 2 * 1024 * 1024;

    const scanRawStderrText = (text: string): void => {
      if (rawStderrHadPgError || text.length === 0) {
        return;
      }
      for (let i = 0; i < text.length; i++) {
        const ch = text[i]!;
        if (ch === '\n' || ch === '\r') {
          if (rawStderrLineHead.length > 0 && isPsqlRawStderrErrorLine(rawStderrLineHead)) {
            rawStderrHadPgError = true;
            return;
          }
          rawStderrLineHead = '';
          rawStderrLineCapped = false;
          continue;
        }
        if (!rawStderrLineCapped) {
          rawStderrLineHead += ch;
          if (rawStderrLineHead.length >= MAX_HEADER_SCAN_CHARS) {
            rawStderrLineCapped = true;
            if (isPsqlRawStderrErrorLine(rawStderrLineHead)) {
              rawStderrHadPgError = true;
              return;
            }
          }
        }
      }
    };

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, clampTimeoutMs(options.timeoutMs));

    child.stdout.on('data', (chunk: Buffer) => {
      if (chunk.length === 0) {
        return;
      }
      if (chunk.length >= MAX_STREAM_STDOUT_TAIL_BYTES) {
        stdoutTailChunks.length = 0;
        stdoutTailChunks.push(chunk.subarray(chunk.length - MAX_STREAM_STDOUT_TAIL_BYTES));
        stdoutTailBytes = MAX_STREAM_STDOUT_TAIL_BYTES;
        return;
      }
      stdoutTailChunks.push(chunk);
      stdoutTailBytes += chunk.length;
      while (stdoutTailBytes > MAX_STREAM_STDOUT_TAIL_BYTES && stdoutTailChunks.length > 1) {
        const head = stdoutTailChunks[0]!;
        if (stdoutTailBytes - head.length >= MAX_STREAM_STDOUT_TAIL_BYTES) {
          stdoutTailChunks.shift();
          stdoutTailBytes -= head.length;
        } else {
          const excess = stdoutTailBytes - MAX_STREAM_STDOUT_TAIL_BYTES;
          stdoutTailChunks[0] = head.subarray(excess);
          stdoutTailBytes -= excess;
        }
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (options.failOnStderrPgError && !rawStderrHadPgError) {
        scanRawStderrText(stderrLineDecoder.write(chunk));
      }
      if (stderrBytes < maxCapture) {
        const remaining = maxCapture - stderrBytes;
        if (chunk.length <= remaining) {
          stderrChunks.push(chunk);
          stderrBytes += chunk.length;
        } else {
          stderrChunks.push(chunk.subarray(0, remaining));
          stderrBytes += remaining;
          stderrTruncated = true;
        }
      } else {
        stderrTruncated = true;
      }
    });

    const streamerPromise = streamHandleWithSha256(fh, child.stdin, {
      gzipped: options.gzipped,
      validateTarFrames: options.validateTarFrames,
      eofPrefix: options.eofPrefix,
      eofTrailer: options.eofTrailer,
      plainSqlGuard: options.plainSqlGuard,
      onError: (err) => {
        if (!streamError) {
          streamError = err;
        }
        child.stdin.end();
        child.kill('SIGTERM');
      },
    });

    child.stdin.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'EPIPE' || err.code === 'ERR_STREAM_DESTROYED') {
        stdinBrokenPipe = true;
        void streamerPromise.then((s) => s.abort());
      } else {
        if (!streamError) {
          streamError = err;
        }
        void streamerPromise.then((s) => s.abort());
      }
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      void streamerPromise.then((s) => s.abort());
      reject(err);
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (options.failOnStderrPgError && !rawStderrHadPgError) {
        scanRawStderrText(stderrLineDecoder.end());
        if (rawStderrLineHead.length > 0 && isPsqlRawStderrErrorLine(rawStderrLineHead)) {
          rawStderrHadPgError = true;
        }
      }
      void streamerPromise
        .then(async (streamer) => {
          const completed = streamer.isCompleted();
          const stdinCompleted =
            !stdinBrokenPipe && child.stdin.writableEnded && child.stdin.writableLength === 0;
          streamer.abort();
          if (timedOut) {
            reject(new TimeoutError(`${options.timeoutLabel} timed out after ${options.timeoutMs}ms`));
            return;
          }
          const digest = await streamer.finalize();
          const outputBytes = streamer.getOutputBytes();
          const stdoutTail = Buffer.concat(stdoutTailChunks).toString('utf8');
          if (streamError) {
            resolve({
              exitCode: code && code !== 0 ? code : 1,
              stdout: stdoutTail,
              stderr: `${streamError.message}\n${Buffer.concat(stderrChunks).toString('utf8')}`.trim(),
              stderrTruncated,
              ...digest,
              outputBytes,
            });
            return;
          }
          if (code === 0 && options.failOnStderrPgError && rawStderrHadPgError) {
            const detail =
              'Restore process exited 0 despite PostgreSQL ERROR/FATAL/PANIC reported on stderr';
            const existingStderr = Buffer.concat(stderrChunks).toString('utf8').trim();
            resolve({
              exitCode: 1,
              stdout: stdoutTail,
              stderr: existingStderr ? `${existingStderr}\n${detail}` : detail,
              stderrTruncated,
              ...digest,
              outputBytes,
            });
            return;
          }
          if (code === 0 && (!completed || !stdinCompleted)) {
            const detail = 'Restore process exited before consuming the entire backup stream';
            const existingStderr = Buffer.concat(stderrChunks).toString('utf8').trim();
            resolve({
              exitCode: 1,
              stdout: stdoutTail,
              stderr: existingStderr ? `${existingStderr}\n${detail}` : detail,
              stderrTruncated,
              ...digest,
              outputBytes,
            });
            return;
          }
          if (
            code === 0 &&
            options.expectedEofLine &&
            outputBytes > 0 &&
            !hasTrailingEofSentinel(stdoutTail, options.expectedEofLine)
          ) {
            const detail =
              'Restore process exited without confirming end-of-stream EOF sentinel and ON_ERROR_STOP=1 (early \\q exit, ON_ERROR_STOP override, open transaction, unterminated COPY/quote/comment, or truncated stream)';
            const existingStderr = Buffer.concat(stderrChunks).toString('utf8').trim();
            resolve({
              exitCode: 1,
              stdout: stdoutTail,
              stderr: existingStderr ? `${existingStderr}\n${detail}` : detail,
              stderrTruncated,
              ...digest,
              outputBytes,
            });
            return;
          }
          resolve({
            exitCode: code ?? 1,
            stdout: stdoutTail,
            stderr: Buffer.concat(stderrChunks).toString('utf8'),
            stderrTruncated,
            ...digest,
            outputBytes,
          });
        })
        .catch(reject);
    });
  });
}
