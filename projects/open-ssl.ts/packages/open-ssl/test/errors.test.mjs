/**
 * Contract tests for the structured native error boundary.
 *
 * Run with `pnpm --filter @wae/open-ssl test` after building the package.
 */
import assert from 'node:assert/strict';
import test from 'node:test';

import { AppError, LEGACY_NATIVE_ERROR_PREFIX_V0, fromNativeError } from '../dist/errors.js';

/** Build a thrown object shaped like the native boundary. */
function nativeError(message, code, detail) {
    const error = new Error(message);
    if (code !== undefined) error.code = code;
    if (detail !== undefined) error.detail = detail;
    return error;
}

test('reads the structured native contract', () => {
    const error = fromNativeError(
        nativeError('provider rejected the order', 'network_error', {
            capability: 'acme-issue',
            platform: 'win32-x64',
        }),
    );
    assert.equal(error.code, 'network_error');
    assert.equal(error.capability, 'acme-issue');
    assert.equal(error.platform, 'win32-x64');
    assert.equal(error.message, 'provider rejected the order');
});

test('preserves an unknown code instead of rewriting it', () => {
    const error = fromNativeError(nativeError('future failure', 'future/error', {}));
    assert.equal(error.code, 'future/error');
});

test('tolerates malformed or missing detail', () => {
    for (const detail of [undefined, null, 'not-an-object', [1, 2], 42]) {
        const error = fromNativeError(nativeError('still structured', 'io_error', detail));
        assert.equal(error.code, 'io_error');
        assert.equal(error.capability, undefined);
        assert.equal(error.platform, undefined);
    }
    const withoutMessage = nativeError('', 'io_error', { platform: 'linux-x64' });
    const error = fromNativeError(withoutMessage);
    assert.equal(error.code, 'io_error');
    assert.equal(error.platform, 'linux-x64');
});

test('keeps the v0 text protocol as a compatibility fallback', () => {
    const payload = JSON.stringify({
        code: 'dependency_blocked',
        capability: 'gui',
        platform: 'win32-x64',
        message: 'runtime missing',
    });
    const error = fromNativeError(new Error(`${LEGACY_NATIVE_ERROR_PREFIX_V0}${payload}`));
    assert.equal(error.code, 'dependency_blocked');
    assert.equal(error.capability, 'gui');
    assert.equal(error.message, 'runtime missing');
});

test('structured code wins over the v0 prefix', () => {
    const error = fromNativeError(
        nativeError(`${LEGACY_NATIVE_ERROR_PREFIX_V0}{"code":"internal_error","message":"old"}`, 'protocol_error', {}),
    );
    assert.equal(error.code, 'protocol_error');
});

test('keeps concurrent payloads independent', async () => {
    const inputs = Array.from({ length: 64 }, (_, index) => {
        const code = `code_${index}`;
        const message = `message_${index}`;
        const locale = index % 2 === 0 ? 'zh-CN' : 'en-US';
        return { code, message, locale };
    });
    const results = await Promise.all(
        inputs.map(async (input) => {
            await Promise.resolve();
            return fromNativeError(nativeError(input.message, input.code, { platform: input.locale }));
        }),
    );
    results.forEach((error, index) => {
        assert.equal(error.code, inputs[index].code);
        assert.equal(error.message, inputs[index].message);
        assert.equal(error.platform, inputs[index].locale);
    });
});

test('serializes the same shape as before', () => {
    const error = new AppError({ code: 'io_error', capability: 'certificate-list', platform: 'linux-x64', message: 'boom' });
    assert.deepEqual(error.toJSON(), {
        code: 'io_error',
        capability: 'certificate-list',
        platform: 'linux-x64',
        message: 'boom',
    });
});
