/**
 * Structured error shape shared by the native boundary, the CLI, and the GUI.
 *
 * The native boundary throws a JS `Error` carrying a stable `code` string and a
 * structured `detail` object. This module normalizes that contract into
 * `AppError`; it never parses serialized JSON out of the message unless a
 * legacy v0 addon is in use.
 */

/** Error payload emitted by the native boundary. */
export interface ErrorPayload {
    code: string;
    capability?: string;
    platform?: string;
    message: string;
}

/** Error thrown by the typed library, the CLI, and the GUI adapter. */
export class AppError extends Error {
    readonly code: string;
    readonly capability?: string;
    readonly platform?: string;

    constructor(payload: ErrorPayload) {
        super(payload.message);
        this.name = 'AppError';
        this.code = payload.code;
        this.capability = payload.capability;
        this.platform = payload.platform;
    }

    /** Machine-readable form. */
    toJSON(): ErrorPayload {
        return {
            code: this.code,
            ...(this.capability ? { capability: this.capability } : {}),
            ...(this.platform ? { platform: this.platform } : {}),
            message: this.message,
        };
    }
}

/**
 * Prefix used by addons built before the structured native error contract.
 *
 * @deprecated v0 legacy transport. Only consulted when the thrown value has no
 * `code` property. New addons never emit it; do not use it in new code.
 */
export const LEGACY_NATIVE_ERROR_PREFIX_V0 = 'wae.error:';

/** Whether the value is already an `AppError`. */
export function isAppError(value: unknown): value is AppError {
    return value instanceof AppError;
}

/** Shape of the exception thrown by the native addon. */
interface NativeErrorLike {
    code?: unknown;
    detail?: unknown;
    message?: unknown;
}

function asText(value: unknown): string | undefined {
    return typeof value === 'string' ? value : undefined;
}

/** Read one optional string field from an object-shaped `detail`. */
function detailText(detail: unknown, key: string): string | undefined {
    if (typeof detail !== 'object' || detail === null || Array.isArray(detail)) return undefined;
    return asText((detail as Record<string, unknown>)[key]);
}

/**
 * Read the structured native contract: `error.code` plus `error.detail`.
 *
 * Unknown codes are preserved as-is; a missing or malformed `detail` only drops
 * the optional capability/platform fields and never throws.
 */
function fromStructured(value: unknown): AppError | null {
    if (typeof value !== 'object' || value === null) return null;
    const native = value as NativeErrorLike;
    const code = asText(native.code);
    if (code === undefined) return null;
    const capability = detailText(native.detail, 'capability');
    const platform = detailText(native.detail, 'platform');
    return new AppError({
        code,
        ...(capability ? { capability } : {}),
        ...(platform ? { platform } : {}),
        message: asText(native.message) ?? '',
    });
}

/**
 * Parse the v0 text protocol.
 *
 * @deprecated v0 legacy transport. Kept only so an older platform addon keeps
 * working; remove once the minimum supported addon advertises structured codes.
 */
function fromLegacyV0(value: unknown): AppError | null {
    const message = value instanceof Error ? value.message : String(value);
    const index = message.indexOf(LEGACY_NATIVE_ERROR_PREFIX_V0);
    if (index < 0) return null;
    try {
        const payload = JSON.parse(
            message.slice(index + LEGACY_NATIVE_ERROR_PREFIX_V0.length),
        ) as Partial<ErrorPayload>;
        if (typeof payload.message !== 'string' || typeof payload.code !== 'string') {
            return null;
        }
        return new AppError({
            code: payload.code,
            ...(typeof payload.capability === 'string' ? { capability: payload.capability } : {}),
            ...(typeof payload.platform === 'string' ? { platform: payload.platform } : {}),
            message: payload.message,
        });
    }
    catch {
        return null;
    }
}

/**
 * Normalize an exception from the native boundary or the filesystem.
 *
 * The native boundary is authoritative: structured `code`/`detail` wins. The v0
 * text protocol is a compatibility fallback only. Other exceptions become
 * `native_unavailable` or `internal_error` with a stable code so agents do not
 * parse prose.
 */
export function fromNativeError(value: unknown): AppError {
    if (value instanceof AppError) return value;
    const structured = fromStructured(value);
    if (structured) return structured;
    const legacy = fromLegacyV0(value);
    if (legacy) return legacy;
    const message = value instanceof Error ? value.message : String(value);
    const lower = message.toLowerCase();
    if (lower.includes('cannot find module') || lower.includes('no native binding')) {
        return new AppError({
            code: 'native_unavailable',
            message:
                `${message}\nRun \`pnpm run build:napi\` from the repository root, ` +
                'or install the matching platform package.',
        });
    }
    return new AppError({ code: 'internal_error', message });
}
