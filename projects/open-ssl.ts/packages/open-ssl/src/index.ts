/**
 * Typed library and command surface over the N-API boundary.
 *
 * One class owns every capability. `new OpenSSL(options)` supplies the issuance
 * defaults and each method accepts overrides, so callers never rebuild an
 * options object per call. The `open-ssl` `bin` in `cli.ts` is a thin
 * `@wae/commander` assembly over this class, and it owns no protocol logic.
 */
import { AppError, fromNativeError } from './errors.js';
import {
    loadNative,
    type AcmeIssueOptions,
    type AcmeTargetOptions,
    type ApiKeyDeleteOptions,
    type ApiKeySetOptions,
    type CsrCreateOptions,
    type CsrExtendedKeyUsage,
    type CsrIdOptions,
    type CsrKeyAlgorithm,
    type CsrKeyUsage,
    type ProjectOptions,
} from './native.js';

export type {
    AcmeIssueOptions,
    AcmeTargetOptions,
    ApiKeyDeleteOptions,
    ApiKeySetOptions,
    CsrCreateOptions,
    CsrExtendedKeyUsage,
    CsrIdOptions,
    CsrKeyAlgorithm,
    CsrKeyUsage,
    ProjectOptions,
} from './native.js';

/** Local-only issuance plan returned by `acmePlan` and by a dry run. */
export interface AcmePlan {
    projectRoot: string;
    kind: 'staging' | 'production';
    dnsProvider: string;
    identifiers: string[];
    secretsFile: string;
    secretsAvailable: boolean;
    dnsTokenAvailable: boolean;
    existingAccount: boolean;
    pendingOrder: string | null;
    requiredSansNote: string[];
}

/** Managed file locations of a delivered generation; never the key body. */
export interface AcmeGenerationPaths {
    certificate: string;
    chain: string;
    privateKey: string;
}

/** Delivered certificate produced by a real issuance run. */
export interface AcmeIssueReport {
    accountUrl: string;
    orderUrl: string;
    generation: string;
    dnsRecordsRemoved: number;
    /** Manual-path records the operator must still delete after delivery. */
    manualRecordsToRemove?: AcmeTxtInstruction[];
    sans: string[];
    certificateSha256: string;
    notBeforeUnix: number;
    notAfterUnix: number;
    paths: AcmeGenerationPaths;
}

/** One TXT record the operator has to place in the DNS console. */
export interface AcmeTxtInstruction {
    fqdn: string;
    value: string;
}

/** Manual dns-01 prepare result: persisted action plus resume instruction. */
export interface AcmeActionRequired {
    actionId: string;
    statusRef: string;
    expiresUnix: number;
    records: AcmeTxtInstruction[];
    nextAction: { command: string; argv: string[] };
}

/** Outcome of `acmeIssue`: a dry run carries the plan, a manual prepare run the action. */
export interface AcmeIssueOutcome {
    dryRun: boolean;
    plan?: AcmePlan;
    report?: AcmeIssueReport;
    actionRequired?: AcmeActionRequired;
}

/** One stored certificate signing request. */
export interface CsrRecord {
    id: string;
    commonName: string;
    organization: string | null;
    organizationalUnit: string | null;
    country: string | null;
    state: string | null;
    locality: string | null;
    emailAddress: string | null;
    dnsNames: string[];
    ipAddresses: string[];
    emails: string[];
    uris: string[];
    keyAlgorithm: 'p256' | 'p384';
    keyUsages: string[];
    extendedKeyUsages: string[];
    requestSha256: string;
    createdUnix: number;
}

/** One request plus its re-verified PEM body and storage location. */
export interface CsrDetail extends CsrRecord {
    subject: string;
    requestPem: string;
    /** The YYDB file the request lives in. */
    storage: string;
    /** The private key was stored together with the request (body never returned). */
    keyStored: boolean;
}

/** One configured DNS provider token; the value is always masked. */
export interface ApiKeySummary {
    provider: string;
    configured: boolean;
    tokenPreview: string;
    tokenLength: number;
}

/** One delivered certificate generation with public certificate facts. */
export interface CertificateSummary {
    id: string;
    certificateSha256: string;
    notAfterUnix: number;
    createdUnix: number;
    current: boolean;
    subject: string;
    issuer: string;
    sans: string[];
    paths: AcmeGenerationPaths;
}

/** Delivered generations plus the id `current` points at. */
export interface CertificateList {
    items: CertificateSummary[];
    current: string | null;
}

/** Capability availability states. `null` means available. */
export type CapabilityState = 'unsupported_platform' | 'not_implemented' | 'dependency_blocked';

/** One capability row. */
export interface CapabilityItem {
    id: string;
    state: CapabilityState | null;
    code: string | null;
    reason: string;
    detail: string;
}

/** Capability report, including the `gui` row added by the native boundary. */
export interface CapabilitiesReport {
    app: string;
    platform: string;
    arch: string;
    version: string;
    items: CapabilityItem[];
    notes: string[];
}

/** GUI open options. */
export interface GuiOptions {
    contentDir?: string;
    title?: string;
    /** Project root the GUI shell binds to; defaults to the working directory. */
    projectRoot?: string;
}

/** Caller identity used by the shared audit facility. */
export interface AuditActor {
    actorKind?: 'user' | 'agent';
    actorId?: string;
    actorSource?: string;
    session?: string;
    host?: string;
}

/** Audit query filter. */
export interface AuditQuery {
    kind?: 'user' | 'agent';
    id?: string;
    fromMs?: number;
    toMs?: number;
    capability?: string;
    limit?: number;
}

/** One audit record as stored by the shared facility. */
export type AuditRecord = Record<string, unknown>;

/** Success payload shared by the meta capabilities. */
export interface OkResult {
    ok: true;
}

/**
 * Issuance defaults shared by every capability call.
 *
 * The constructor takes the same shape, and each method accepts a partial
 * override. Domain capabilities added by later rounds (ACME issuance, CSR,
 * keystore) read their defaults from here, so callers configure once.
 */
export interface OpenSSLOptions {
    /** Default audit actor applied by `configureAudit()`. */
    actor?: AuditActor;
    /** ACME directory URL for issuance capabilities. */
    acmeDirectoryUrl?: string;
    /** ACME account contact email. */
    accountEmail?: string;
    /** DNS names the issuance capabilities default to. */
    domains?: string[];
    /** Per-call timeout in milliseconds. */
    timeoutMs?: number;
}

/** Per-call overrides accepted by `invoke`. */
export interface InvokeOverrides extends Partial<Omit<OpenSSLOptions, 'actor'>> {}

/**
 * A client for one set of issuance defaults.
 *
 * ```ts
 * const ssl = new OpenSSL({
 *     acmeDirectoryUrl: 'https://acme-staging-v02.api.letsencrypt.org/directory',
 *     accountEmail: 'me@example.com',
 *     domains: ['*.example.com'],
 * });
 * const report = ssl.capabilities();
 * ```
 */
export class OpenSSL {
    readonly #defaults: OpenSSLOptions;

    constructor(options: OpenSSLOptions = {}) {
        this.#defaults = { ...options };
    }

    /** Native addon version. */
    version(): string {
        return this.#invoke(() => loadNative().version());
    }

    /** Capability report, including rows owned by the upstream facade. */
    capabilities(): CapabilitiesReport {
        return this.#invoke(() => loadNative().capabilities() as CapabilitiesReport);
    }

    /**
     * Resolve one domain capability by its stable id.
     *
     * Available capabilities have dedicated methods, so this raises their
     * refusal instead of silently doing nothing. The constructor defaults are
     * forwarded as the call parameters.
     */
    invoke<T = unknown>(capability: string, overrides: InvokeOverrides = {}): T {
        const { actor: _actor, ...defaults } = this.#defaults;
        const params = { ...defaults, ...overrides };
        return this.#invoke(() => loadNative().invoke(capability, params) as T);
    }

    /**
     * Read the local-only issuance plan.
     *
     * Inspects project state and provider-token availability without creating
     * an account or order, writing files, touching DNS, or generating keys.
     */
    acmePlan(options: AcmeTargetOptions): AcmePlan {
        return this.#invoke(() => loadNative().acmePlan({ ...options }) as AcmePlan);
    }

    /**
     * Drive certificate issuance to a delivered generation, or plan only.
     *
     * `dryRun: true` is exactly `acmePlan`. A real run reads the provider token
     * from the calling project's `.secrets/open-ssl.json`, publishes the DNS
     * challenges, and returns the delivered report; any failure is a structured
     * `AppError`, never a silent blocked result.
     */
    acmeIssue(options: AcmeIssueOptions): AcmeIssueOutcome {
        return this.#invoke(() => loadNative().acmeIssue({ ...options }) as AcmeIssueOutcome);
    }

    /** Create and persist one CSR together with its private key. */
    csrCreate(options: CsrCreateOptions): CsrDetail {
        return this.#invoke(() => loadNative().csrCreate({ ...options }) as CsrDetail);
    }

    /** List persisted CSRs, newest first. */
    csrList(options: ProjectOptions = {}): CsrRecord[] {
        return this.#invoke(() => loadNative().csrList({ ...options }) as CsrRecord[]);
    }

    /** Re-verify one CSR and return its PEM body and controlled paths. */
    csrInspect(options: CsrIdOptions): CsrDetail {
        return this.#invoke(() => loadNative().csrInspect({ ...options }) as CsrDetail);
    }

    /** Delete one CSR together with its private key. */
    csrDelete(options: CsrIdOptions): { ok: true; deleted: string } {
        return this.#invoke(() => loadNative().csrDelete({ ...options }) as { ok: true; deleted: string });
    }

    /** List configured DNS provider tokens with masked values only. */
    apiKeyList(options: ProjectOptions = {}): ApiKeySummary[] {
        return this.#invoke(() => loadNative().apiKeyList({ ...options }) as ApiKeySummary[]);
    }

    /** Create or rotate one DNS provider token. The token never appears in audit records. */
    apiKeySet(options: ApiKeySetOptions): ApiKeySummary {
        return this.#invoke(() => loadNative().apiKeySet({ ...options }) as ApiKeySummary);
    }

    /** Remove one DNS provider token. */
    apiKeyDelete(options: ApiKeyDeleteOptions): { ok: true; provider: string } {
        return this.#invoke(() => loadNative().apiKeyDelete({ ...options }) as { ok: true; provider: string });
    }

    /** List delivered certificate generations with public certificate facts. */
    certificateList(options: ProjectOptions = {}): CertificateList {
        return this.#invoke(() => loadNative().certificateList({ ...options }) as CertificateList);
    }

    /** Configure the shared audit facility, defaulting to the constructor actor. */
    configureAudit(actor: AuditActor = this.#defaults.actor ?? {}): OkResult {
        return this.#invoke(() => loadNative().configureAudit({ ...actor }) as OkResult);
    }

    /** Read audit entries for the current actor as structured records. */
    auditQuery(filter: AuditQuery = {}): AuditRecord[] {
        const json = this.#invoke(() => loadNative().auditQuery({ ...filter }));
        return this.#invoke(() => JSON.parse(json) as AuditRecord[]);
    }

    /** Open the GUI window. */
    openGui(options: GuiOptions = {}): { backend: string; projectRoot: string } {
        return this.#invoke(() => loadNative().openGui({ ...options }) as { backend: string; projectRoot: string });
    }

    /** Pump one GUI event batch. */
    pumpEvents(): boolean {
        return this.#invoke(() => loadNative().pumpEvents());
    }

    /** Request GUI close. */
    closeGui(): boolean {
        return this.#invoke(() => loadNative().closeGui());
    }

    /** Whether the GUI window is still open. */
    isGuiOpen(): boolean {
        return this.#invoke(() => loadNative().isGuiOpen());
    }

    /**
     * Serve the loopback harness channel over the open GUI window.
     *
     * Active only when `WAE_HARNESS_PORT` is set; returns `false` immediately
     * otherwise. Blocks until the harness client closes the channel.
     */
    serveHarness(): boolean {
        return this.#invoke(() => loadNative().serveHarness());
    }

    /**
     * Open the GUI and pump until the window closes.
     *
     * Under `wae-harness run` the app instead serves the control channel, which
     * drives this same window and pumps it for the whole session.
     */
    async runGui(options: GuiOptions = {}): Promise<string> {
        const opened = this.openGui(options);
        if (process.env.WAE_HARNESS_PORT) {
            this.serveHarness();
        }
        else {
            while (this.pumpEvents()) {
                await new Promise((resolve) => setTimeout(resolve, 16));
            }
        }
        this.closeGui();
        return opened.backend;
    }

    /** Convert native boundary failures into `AppError`. */
    #invoke<T>(run: () => T): T {
        try {
            return run();
        }
        catch (error) {
            throw fromNativeError(error);
        }
    }
}

export { AppError, fromNativeError } from './errors.js';
