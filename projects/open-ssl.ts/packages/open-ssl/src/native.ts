/**
 * Lazy loader for the platform-native addon.
 *
 * The addon is an optional dependency. It is loaded only when a native
 * capability is called, so `--help`, `version`, and locale resolution work on
 * machines without the binary.
 */
import { createRequire } from 'node:module';
import { AppError } from './errors.js';

const require = createRequire(import.meta.url);
const PLATFORM_PACKAGE = '@wae/open-ssl-win32-x64';

/** Raw surface exported by the Rust `napi` crate. */
export interface NativeBindings {
    version(): string;
    capabilities(): unknown;
    invoke(capability: string, params?: unknown): unknown;
    openGui(options?: { contentDir?: string; title?: string; projectRoot?: string }): unknown;
    pumpEvents(): boolean;
    closeGui(): boolean;
    isGuiOpen(): boolean;
    serveHarness(): boolean;
    configureAudit(options: {
        actorKind?: string;
        actorId?: string;
        actorSource?: string;
        session?: string;
        host?: string;
    }): unknown;
    auditQuery(filter?: {
        kind?: string;
        id?: string;
        fromMs?: number;
        toMs?: number;
        capability?: string;
        limit?: number;
    }): string;
    acmePlan(options: AcmeTargetOptions): unknown;
    acmeIssue(options: AcmeIssueOptions): unknown;
    csrCreate(options: CsrCreateOptions): unknown;
    csrList(options?: ProjectOptions): unknown;
    csrInspect(options: CsrIdOptions): unknown;
    csrDelete(options: CsrIdOptions): unknown;
    apiKeyList(options?: ProjectOptions): unknown;
    apiKeySet(options: ApiKeySetOptions): unknown;
    apiKeyDelete(options: ApiKeyDeleteOptions): unknown;
    certificateList(options?: ProjectOptions): unknown;
}

/**
 * Non-secret issuance target shared by plan and issue.
 *
 * Everything except `identifiers` may be omitted: the project's
 * `open-ssl.json` supplies `kind`, `dnsProvider`, zone and contacts, and the
 * final defaults are `staging` plus the interactive `manual` provider. A
 * value passed here always wins over the configuration.
 */
export interface AcmeTargetOptions {
    kind?: 'staging' | 'production';
    dnsProvider?: string;
    identifiers: string[];
    projectRoot?: string;
}

/** Full issuance options; a real `cloudflare` run demands a zone from flags or `open-ssl.json`. */
export interface AcmeIssueOptions extends AcmeTargetOptions {
    dryRun: boolean;
    dnsZoneId?: string;
    dnsZoneName?: string;
    contact?: string[];
    /**
     * With `dnsProvider: 'manual'`: stable id of a persisted `PendingAction`
     * from an earlier prepare run. The resume run re-validates the order
     * fingerprint, responds to the challenges and delivers; unknown, expired
     * or mismatched ids are rejected.
     */
    action?: string;
}

/** Project selection shared by the non-issuance capabilities. */
export interface ProjectOptions {
    projectRoot?: string;
}

/** Curve choice for a new CSR key pair. */
export type CsrKeyAlgorithm = 'p256' | 'p384';

/** Key usage bits accepted by the CSR builder. */
export type CsrKeyUsage =
    | 'digitalSignature'
    | 'nonRepudiation'
    | 'keyEncipherment'
    | 'dataEncipherment'
    | 'keyAgreement'
    | 'keyCertSign'
    | 'cRLSign';

/** Extended key usage purposes accepted by the CSR builder. */
export type CsrExtendedKeyUsage =
    | 'serverAuth'
    | 'clientAuth'
    | 'codeSigning'
    | 'emailProtection'
    | 'timeStamping'
    | 'ocspSigning';

/**
 * Options for creating one CSR.
 *
 * `commonName` is the only required field. Every SAN list may be empty; when
 * all of them are empty the common name is used as the only DNS SAN.
 */
export interface CsrCreateOptions extends ProjectOptions {
    commonName: string;
    organization?: string;
    organizationalUnit?: string;
    /** Two-letter country code. */
    country?: string;
    state?: string;
    locality?: string;
    /** Subject `emailAddress` attribute. */
    emailAddress?: string;
    dnsNames?: string[];
    ipAddresses?: string[];
    /** `rfc822Name` SAN entries. */
    emails?: string[];
    /** `uniformResourceIdentifier` SAN entries. */
    uris?: string[];
    keyAlgorithm?: CsrKeyAlgorithm;
    keyUsages?: CsrKeyUsage[];
    extendedKeyUsages?: CsrExtendedKeyUsage[];
}

/** Options addressing one stored CSR. */
export interface CsrIdOptions extends ProjectOptions {
    id: string;
}

/** Options for setting or rotating a DNS provider token. */
export interface ApiKeySetOptions extends ProjectOptions {
    provider: string;
    token: string;
}

/** Options for deleting a DNS provider token. */
export interface ApiKeyDeleteOptions extends ProjectOptions {
    provider: string;
}

let cached: NativeBindings | null = null;

/** Load the native addon once. */
export function loadNative(): NativeBindings {
    if (cached) return cached;
    try {
        cached = require(PLATFORM_PACKAGE) as NativeBindings;
        return cached;
    }
    catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        throw new AppError({
            code: 'native_unavailable',
            platform: `${process.platform}-${process.arch}`,
            message:
                `cannot load ${PLATFORM_PACKAGE}: ${message}\n` +
                'Run `pnpm run build:napi` from the repository root, ' +
                'or install the matching platform package.',
        });
    }
}
