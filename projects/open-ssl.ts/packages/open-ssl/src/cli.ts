#!/usr/bin/env node
/**
 * Agent-facing `open-ssl` command, assembled with `@wae/commander`.
 *
 * Contract:
 * - non-interactive, always exits with a stable code
 * - `--json` returns `{ ok, data }` or `{ ok: false, error }` under `wae.cli-result/v0`
 * - inspection and issuance are separate capabilities, and inspection never writes
 * - every mutating command supports `--dry-run`
 * - every command configures the audit actor before calling the native layer
 *
 * The command tree owns presentation only. Every operation goes through
 * `new OpenSSL(options)`, which forwards to the N-API exports.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { CliError, createCli, EXIT, type ActionRequiredDescriptor, type CommandContext, type ParsedOptions } from '@wae/commander';

import {
    AppError,
    OpenSSL,
    fromNativeError,
    type AcmeActionRequired,
    type AcmeIssueOptions,
    type AcmeIssueOutcome,
    type AcmePlan,
    type AcmeTargetOptions,
    type ApiKeySummary,
    type CapabilityItem,
    type CertificateList,
    type CsrDetail,
    type CsrExtendedKeyUsage,
    type CsrKeyAlgorithm,
    type CsrKeyUsage,
    type CsrRecord,
} from './index.js';
import { loadRuntimeContract, type ActorChannel } from './runtime.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const localesDir = path.join(here, '..', 'locales');

const cli = createCli('open-ssl')
    .locales(localesDir)
    .intro('cli.intro')
    .option('--actor <id>', 'cli.opt.actor')
    .option('--actor-kind <kind>', 'cli.opt.actor-kind')
    .option('--actor-source <source>', 'cli.opt.actor-source');

const ssl = new OpenSSL();

function stringOption(options: ParsedOptions, key: string): string | undefined {
    const value = options[key];
    return typeof value === 'string' && value.trim() ? value : undefined;
}

function flag(options: ParsedOptions, key: string): boolean {
    return options[key] === true;
}

function stringArrayOption(options: ParsedOptions, key: string): string[] {
    const value = options[key];
    if (value === undefined) return [];
    if (Array.isArray(value)) return value.map((item) => String(item));
    if (typeof value === 'string') return [value];
    throw new AppError({ code: 'invalid_argument', message: `\`--${key}\` accepts values only` });
}

/** Repeated option that distinguishes "not supplied" from an explicit empty list. */
function optionalStringArrayOption(options: ParsedOptions, key: string): string[] | undefined {
    const values = stringArrayOption(options, key);
    return values.length ? values : undefined;
}

function integerOption(options: ParsedOptions, key: string): number | undefined {
    const raw = stringOption(options, key);
    if (raw === undefined) return undefined;
    const value = Number(raw);
    if (!Number.isInteger(value) || value < 0) {
        throw new AppError({ code: 'invalid_argument', message: `\`--${key}\` must be a non-negative integer` });
    }
    return value;
}

const runtime = loadRuntimeContract();

/** Resolve one actor field from the channel declared in `audit.actor`. */
function actorValue(channel: ActorChannel | undefined, fromFlag: string | undefined, envKey: string, hostDefault: string): string {
    switch (channel) {
        case 'env':
            return process.env[envKey]?.trim() || hostDefault;
        case 'host':
        case 'session':
            return hostDefault;
        case 'flag':
        default:
            return fromFlag ?? hostDefault;
    }
}

/** Configure the audit actor before any capability call. */
function bootstrap(options: ParsedOptions): void {
    const mapping = runtime.audit?.actor;
    const kind = actorValue(mapping?.kind, stringOption(options, 'actor-kind'), 'WAE_ACTOR_KIND', 'user');
    if (kind !== 'user' && kind !== 'agent') {
        throw new AppError({ code: 'invalid_argument', message: '`--actor-kind` must be `user` or `agent`' });
    }
    ssl.configureAudit({
        actorKind: kind,
        actorId: actorValue(mapping?.id, stringOption(options, 'actor'), 'WAE_ACTOR_ID', 'unknown'),
        actorSource: actorValue(mapping?.source, stringOption(options, 'actor-source'), 'WAE_ACTOR_SOURCE', 'cli'),
    });
}

function emit(ctx: CommandContext, data: unknown, human: string): void {
    ctx.emitResult(data, human);
}

function exitFor(code: string | undefined): number {
    switch (code) {
        case 'unsupported_platform':
        case 'not_implemented':
        case 'dependency_blocked':
            return EXIT.CAPABILITY;
        case 'invalid_argument':
        case 'unknown_command':
            return EXIT.USAGE;
        case 'canceled':
            return EXIT.CANCELED;
        default:
            return EXIT.FAILURE;
    }
}

function fail(ctx: CommandContext, error: unknown): number {
    // Framework errors (exit 3/4/5 envelopes) belong to `@wae/commander` dispatch.
    if (error instanceof CliError) throw error;
    const appError = fromNativeError(error);
    ctx.emitFailure({ code: appError.code, message: appError.message });
    return exitFor(appError.code);
}

function formatCapabilities(items: CapabilityItem[], notes: string[]): string {
    const rows = items.map((item) => [item.id, item.state ?? 'supported', item.reason].join('\t'));
    const lines = [['capability', 'state', 'reason'].join('\t'), ...rows];
    if (notes.length) lines.push('', ...notes.map((note) => `note: ${note}`));
    return lines.join('\n');
}

/** Resolve one domain capability. The skeleton refuses before any side effect. */
function resolve(options: ParsedOptions, ctx: CommandContext, capability: string, mutating: boolean): number {
    try {
        if (mutating && flag(options, 'dry-run')) {
            // The dry-run flag is part of the contract even while the capability
            // refuses. The plan itself cannot exist before implementation, so the
            // refusal still decides the exit code.
            ctx.stderr('dry-run: plan unavailable because the capability is not implemented');
        }
        bootstrap(options);
        const data = ssl.invoke(capability);
        emit(ctx, data, String(data));
        return EXIT.OK;
    }
    catch (error) {
        return fail(ctx, error);
    }
}

cli.command('capabilities', 'cli.cmd.capabilities').actionCtx(async (options, _args, ctx) => {
    try {
        bootstrap(options);
        const report = ssl.capabilities();
        emit(ctx, report, formatCapabilities(report.items, report.notes));
        return EXIT.OK;
    }
    catch (error) {
        return fail(ctx, error);
    }
});

cli.command('version', 'cli.cmd.version').actionCtx(async (options, _args, ctx) => {
    try {
        bootstrap(options);
        const current = ssl.version();
        emit(ctx, { version: current }, current);
        return EXIT.OK;
    }
    catch (error) {
        return fail(ctx, error);
    }
});

cli.command('audit', 'cli.cmd.audit')
    .option('--kind <kind>', 'cli.opt.kind', { enum: ['user', 'agent'] })
    .option('--id <id>', 'cli.opt.id')
    .option('--capability <name>', 'cli.opt.capability')
    .option('--from-ms <n>', 'cli.opt.from-ms')
    .option('--to-ms <n>', 'cli.opt.to-ms')
    .option('--limit <n>', 'cli.opt.limit')
    .actionCtx(async (options, _args, ctx) => {
        try {
            bootstrap(options);
            const entries = ssl.auditQuery({
                kind: stringOption(options, 'kind') === 'agent' ? 'agent' : stringOption(options, 'kind') === 'user' ? 'user' : undefined,
                id: stringOption(options, 'id'),
                capability: stringOption(options, 'capability'),
                fromMs: integerOption(options, 'from-ms'),
                toMs: integerOption(options, 'to-ms'),
                limit: integerOption(options, 'limit'),
            });
            emit(ctx, entries, JSON.stringify(entries, null, 2));
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

cli.command('gui', 'cli.cmd.gui')
    .option('--content-dir <path>', 'cli.opt.content-dir')
    .option('--project <path>', 'cli.opt.project')
    .actionCtx(async (options, _args, ctx) => {
        try {
            bootstrap(options);
            const projectRoot = stringOption(options, 'project');
            const backend = await ssl.runGui({ contentDir: stringOption(options, 'content-dir'), projectRoot });
            emit(ctx, { backend, projectRoot }, `closed (${backend})`);
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

/**
 * Shared target parsing for `acme-plan` and `acme-issue`.
 *
 * Domains are positional; every other value may come from the project's
 * `open-ssl.json` instead of a flag, so the ordinary invocation is just
 * `open-ssl acme-issue <domain...>`. Flags still override the configuration.
 */
function acmeTarget(options: ParsedOptions, domains: string[]): AcmeTargetOptions {
    const kind = stringOption(options, 'kind');
    if (kind !== undefined && kind !== 'staging' && kind !== 'production') {
        throw new AppError({ code: 'invalid_argument', message: '`--kind` must be `staging` or `production`' });
    }
    const identifiers = domains.length ? domains : stringArrayOption(options, 'identifier');
    if (!identifiers.length) {
        throw new AppError({ code: 'invalid_argument', message: 'usage: `open-ssl acme-plan <domain...>` or `open-ssl acme-issue <domain...>` (provider and zone live in `open-ssl.json`)' });
    }
    const dnsProvider = stringOption(options, 'dns-provider');
    const projectRoot = stringOption(options, 'project');
    const target: AcmeTargetOptions = { identifiers };
    if (kind) target.kind = kind as 'staging' | 'production';
    if (dnsProvider) target.dnsProvider = dnsProvider;
    if (projectRoot) target.projectRoot = projectRoot;
    return target;
}

function formatPlan(plan: AcmePlan): string {
    const lines = [
        `${plan.identifiers.join(', ')} via ${plan.dnsProvider} against the ${plan.kind} directory`,
        `secrets file: ${plan.secretsFile} (${plan.secretsAvailable ? 'valid' : 'missing or invalid'})`,
        `dns token: ${plan.dnsTokenAvailable ? 'available' : 'missing'}`,
        `account: ${plan.existingAccount ? 'reusable' : 'will be created'}`,
    ];
    if (plan.pendingOrder) lines.push(`pending order: ${plan.pendingOrder}`);
    lines.push(...plan.requiredSansNote.map((note) => `note: ${note}`));
    return lines.join('\n');
}

/** Human rendering of one persisted manual DNS action: records plus the resume command. */
function formatActionRequired(pending: AcmeActionRequired): string {
    const lines = pending.records.map((record) => `TXT  ${record.fqdn}  ${record.value}`);
    lines.push('', `expires: ${new Date(pending.expiresUnix * 1000).toISOString()}`);
    lines.push(`resume with: ${pending.nextAction.command} ${pending.nextAction.argv.join(' ')}`);
    return lines.join('\n');
}

function formatIssue(outcome: AcmeIssueOutcome): string {
    if (outcome.dryRun) return `dry run\n${outcome.plan ? formatPlan(outcome.plan) : ''}`;
    const report = outcome.report;
    if (!report) return 'no outcome';
    const lines = [
        `delivered generation ${report.generation}`,
        `sans: ${report.sans.join(', ')}`,
        `fingerprint sha256: ${report.certificateSha256}`,
        `valid from ${new Date(report.notBeforeUnix * 1000).toISOString()} until ${new Date(report.notAfterUnix * 1000).toISOString()}`,
        `certificate: ${report.paths.certificate}`,
        `chain: ${report.paths.chain}`,
        `private key: ${report.paths.privateKey}`,
        `account: ${report.accountUrl}`,
        `order: ${report.orderUrl}`,
        `dns records removed: ${report.dnsRecordsRemoved}`,
    ];
    for (const record of report.manualRecordsToRemove ?? []) {
        lines.push(`remove this manual TXT record: ${record.fqdn}  ${record.value}`);
    }
    return lines.join('\n');
}

function actionDescriptor(pending: AcmeActionRequired): ActionRequiredDescriptor {
    return {
        actionId: pending.actionId,
        statusRef: pending.statusRef,
        expiresAt: new Date(pending.expiresUnix * 1000).toISOString(),
        nextAction: pending.nextAction,
    };
}

cli.command('acme-plan', 'cli.cmd.acme-plan')
    .option('--kind <kind>', 'cli.opt.acme-kind')
    .option('--dns-provider <id>', 'cli.opt.dns-provider')
    .option('--identifier <domain>...', 'cli.opt.identifier')
    .option('--project <path>', 'cli.opt.project')
    .actionCtx(async (options, args, ctx) => {
        try {
            bootstrap(options);
            const plan = ssl.acmePlan(acmeTarget(options, args));
            emit(ctx, plan, formatPlan(plan));
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

cli.command('acme-issue', 'cli.cmd.acme-issue')
    .option('--kind <kind>', 'cli.opt.acme-kind')
    .option('--dns-provider <id>', 'cli.opt.dns-provider')
    .option('--identifier <domain>...', 'cli.opt.identifier')
    .option('--contact <uri>...', 'cli.opt.contact')
    .option('--dns-zone-id <id>', 'cli.opt.dns-zone-id')
    .option('--dns-zone-name <name>', 'cli.opt.dns-zone-name')
    .option('--project <path>', 'cli.opt.project')
    .option('--dry-run', 'cli.opt.dry-run')
    .option('--action <id>', 'cli.opt.action')
    .interactive({
        policy: 'optional',
        promptKeys: { dnsRecords: 'cli.prompt.dns-records' },
        nonInteractiveInputs: ['dns-provider', 'dns-zone-id', 'dns-zone-name', 'action'],
        continuation: { resumeInputs: ['action'] },
    })
    .actionCtx(async (options, args, ctx) => {
        try {
            bootstrap(options);
            const target: AcmeIssueOptions = {
                ...acmeTarget(options, args),
                dryRun: flag(options, 'dry-run'),
                dnsZoneId: stringOption(options, 'dns-zone-id'),
                dnsZoneName: stringOption(options, 'dns-zone-name'),
                contact: stringArrayOption(options, 'contact'),
            };
            const resume = stringOption(options, 'action');
            if (resume) target.action = resume;
            let outcome = ssl.acmeIssue(target);
            const pending = outcome.actionRequired;
            if (pending) {
                const descriptor = actionDescriptor(pending);
                if (ctx.isInteractive()) {
                    const result = await ctx.prompt.awaitAction({
                        ...descriptor,
                        instructionsKey: 'cli.prompt.dns-records',
                        args: { records: pending.records.map((record) => `TXT  ${record.fqdn}  ${record.value}`).join('\n') },
                    });
                    if (result === 'confirmed') {
                        outcome = ssl.acmeIssue({ ...target, action: pending.actionId });
                        if (!outcome.report) return ctx.actionRequired(descriptor);
                    }
                    else return ctx.actionRequired(descriptor);
                }
                else {
                    if (!flag(options, 'json')) ctx.stderr(formatActionRequired(pending));
                    return ctx.actionRequired(descriptor);
                }
            }
            emit(ctx, outcome, formatIssue(outcome));
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

function formatCsrList(items: CsrRecord[]): string {
    if (!items.length) return 'no certificate signing requests';
    const lines = [['id', 'commonName', 'key', 'sans', 'created'].join('\t')];
    for (const item of items) {
        const sans = [...item.dnsNames, ...item.ipAddresses, ...item.emails, ...item.uris];
        lines.push([
            item.id,
            item.commonName,
            item.keyAlgorithm,
            sans.join(','),
            new Date(item.createdUnix * 1000).toISOString(),
        ].join('\t'));
    }
    return lines.join('\n');
}

function formatCsr(detail: CsrDetail): string {
    return [
        `id: ${detail.id}`,
        `subject: ${detail.subject}`,
        `key: ${detail.keyAlgorithm}`,
        `keyUsage: ${detail.keyUsages.join(', ') || '(none)'}`,
        `extendedKeyUsage: ${detail.extendedKeyUsages.join(', ') || '(none)'}`,
        `dns: ${detail.dnsNames.join(', ') || '(none)'}`,
        `ip: ${detail.ipAddresses.join(', ') || '(none)'}`,
        `email: ${detail.emails.join(', ') || '(none)'}`,
        `uri: ${detail.uris.join(', ') || '(none)'}`,
        `sha256: ${detail.requestSha256}`,
        `storage: ${detail.storage}`,
        `private key stored: ${detail.keyStored ? 'yes' : 'no'}`,
        '',
        detail.requestPem,
    ].join('\n');
}

function formatApiKeys(items: ApiKeySummary[]): string {
    if (!items.length) return 'no DNS provider API keys';
    const lines = [['provider', 'configured', 'token', 'length'].join('\t')];
    for (const item of items) {
        lines.push([item.provider, String(item.configured), item.tokenPreview, String(item.tokenLength)].join('\t'));
    }
    return lines.join('\n');
}

function formatCertificates(list: CertificateList): string {
    if (!list.items.length) return 'no delivered certificate generations';
    const lines = [['id', 'current', 'subject', 'sans', 'notAfter'].join('\t')];
    for (const item of list.items) {
        lines.push([
            item.id,
            item.current ? 'yes' : 'no',
            item.subject,
            item.sans.join(','),
            new Date(item.notAfterUnix * 1000).toISOString(),
        ].join('\t'));
    }
    return lines.join('\n');
}

/** One positional argument, or a stable usage error. */
function positional(args: string[], usage: string): string {
    const value = args[0]?.trim();
    if (!value) throw new AppError({ code: 'invalid_argument', message: `usage: ${usage}` });
    return value;
}

/** Validate the CSR key curve flag. */
function keyAlgorithmOption(options: ParsedOptions): CsrKeyAlgorithm | undefined {
    const raw = stringOption(options, 'key-algorithm');
    if (raw === undefined) return undefined;
    if (raw === 'p256' || raw === 'p384') return raw;
    throw new AppError({ code: 'invalid_argument', message: '`--key-algorithm` must be `p256` or `p384`' });
}

cli.command('csr-create', 'cli.cmd.csr-create')
    .option('--san <dns>...', 'cli.opt.san')
    .option('--ip <address>...', 'cli.opt.csr-ip')
    .option('--san-email <address>...', 'cli.opt.csr-email')
    .option('--uri <uri>...', 'cli.opt.csr-uri')
    .option('--organization <name>', 'cli.opt.csr-organization')
    .option('--organizational-unit <name>', 'cli.opt.csr-organizational-unit')
    .option('--country <code>', 'cli.opt.csr-country')
    .option('--state <name>', 'cli.opt.csr-state')
    .option('--locality <name>', 'cli.opt.csr-locality')
    .option('--email <address>', 'cli.opt.csr-subject-email')
    .option('--key-algorithm <algorithm>', 'cli.opt.csr-key-algorithm')
    .option('--key-usage <usage>...', 'cli.opt.csr-key-usage')
    .option('--eku <usage>...', 'cli.opt.csr-eku')
    .actionCtx(async (options, args, ctx) => {
        try {
            bootstrap(options);
            const commonName = positional(args, 'open-ssl csr-create <common-name> [--san <dns>...]');
            const detail = ssl.csrCreate({
                commonName,
                organization: stringOption(options, 'organization'),
                organizationalUnit: stringOption(options, 'organizational-unit'),
                country: stringOption(options, 'country'),
                state: stringOption(options, 'state'),
                locality: stringOption(options, 'locality'),
                emailAddress: stringOption(options, 'email'),
                dnsNames: stringArrayOption(options, 'san'),
                ipAddresses: stringArrayOption(options, 'ip'),
                emails: stringArrayOption(options, 'san-email'),
                uris: stringArrayOption(options, 'uri'),
                keyAlgorithm: keyAlgorithmOption(options),
                keyUsages: optionalStringArrayOption(options, 'key-usage') as CsrKeyUsage[] | undefined,
                extendedKeyUsages: optionalStringArrayOption(options, 'eku') as CsrExtendedKeyUsage[] | undefined,
            });
            emit(ctx, detail, formatCsr(detail));
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

cli.command('csr-list', 'cli.cmd.csr-list')
    .actionCtx(async (options, _args, ctx) => {
        try {
            bootstrap(options);
            const items = ssl.csrList();
            emit(ctx, items, formatCsrList(items));
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

cli.command('csr-inspect', 'cli.cmd.csr-inspect')
    .actionCtx(async (options, args, ctx) => {
        try {
            bootstrap(options);
            const id = positional(args, 'open-ssl csr-inspect <id>');
            const detail = ssl.csrInspect({ id });
            emit(ctx, detail, formatCsr(detail));
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

cli.command('csr-delete', 'cli.cmd.csr-delete')
    .option('--dry-run', 'cli.opt.dry-run')
    .actionCtx(async (options, args, ctx) => {
        try {
            bootstrap(options);
            if (flag(options, 'dry-run')) {
                ctx.stderr('dry-run: no records removed');
                return EXIT.OK;
            }
            const id = positional(args, 'open-ssl csr-delete <id>');
            const result = ssl.csrDelete({ id });
            emit(ctx, result, `deleted CSR ${result.deleted}`);
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

cli.command('api-key-list', 'cli.cmd.api-key-list')
    .option('--project <path>', 'cli.opt.project')
    .actionCtx(async (options, _args, ctx) => {
        try {
            bootstrap(options);
            const items = ssl.apiKeyList({ projectRoot: stringOption(options, 'project') });
            emit(ctx, items, formatApiKeys(items));
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

cli.command('api-key-set', 'cli.cmd.api-key-set')
    .option('--provider <id>', 'cli.opt.provider')
    .option('--token <token>', 'cli.opt.token')
    .option('--project <path>', 'cli.opt.project')
    .option('--dry-run', 'cli.opt.dry-run')
    .actionCtx(async (options, args, ctx) => {
        try {
            bootstrap(options);
            const provider = stringOption(options, 'provider') ?? args[0]?.trim();
            const token = stringOption(options, 'token');
            if (!provider) throw new AppError({ code: 'invalid_argument', message: 'usage: open-ssl api-key-set <provider> --token <token>' });
            if (!token) throw new AppError({ code: 'invalid_argument', message: '`--token <token>` is required' });
            if (flag(options, 'dry-run')) {
                ctx.stderr(`dry-run: would set the API key for ${provider}`);
                return EXIT.OK;
            }
            const summary = ssl.apiKeySet({ provider, token, projectRoot: stringOption(options, 'project') });
            emit(ctx, summary, `${summary.provider}: ${summary.tokenPreview}`);
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

cli.command('api-key-delete', 'cli.cmd.api-key-delete')
    .option('--provider <id>', 'cli.opt.provider')
    .option('--project <path>', 'cli.opt.project')
    .option('--dry-run', 'cli.opt.dry-run')
    .actionCtx(async (options, args, ctx) => {
        try {
            bootstrap(options);
            const provider = stringOption(options, 'provider') ?? args[0]?.trim();
            if (!provider) throw new AppError({ code: 'invalid_argument', message: 'usage: open-ssl api-key-delete <provider>' });
            if (flag(options, 'dry-run')) {
                ctx.stderr(`dry-run: would delete the API key for ${provider}`);
                return EXIT.OK;
            }
            const result = ssl.apiKeyDelete({ provider, projectRoot: stringOption(options, 'project') });
            emit(ctx, result, `deleted API key for ${result.provider}`);
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

cli.command('certificate-list', 'cli.cmd.certificate-list')
    .option('--project <path>', 'cli.opt.project')
    .actionCtx(async (options, _args, ctx) => {
        try {
            bootstrap(options);
            const list = ssl.certificateList({ projectRoot: stringOption(options, 'project') });
            emit(ctx, list, formatCertificates(list));
            return EXIT.OK;
        }
        catch (error) {
            return fail(ctx, error);
        }
    });

for (const [id, mutating] of [
    ['certificate-inspect', false],
    ['certificate-issue', true],
    ['certificate-renew', true],
    ['certificate-revoke', true],
    ['ca-create', true],
    ['private-key-store', true],
    ['certificate-store', true],
    ['remote-agent', true],
    ['host-install', true],
    ['host-uninstall', true],
] as const) {
    const command = cli.command(id, `cli.cmd.${id}`);
    if (mutating) command.option('--dry-run', 'cli.opt.dry-run');
    command.actionCtx(async (options, _args, ctx) => resolve(options, ctx, id, mutating));
}

/** Exported for build tooling, which reads the command tree without running `--help`. */
export { cli };

/** Nearest `package.json` name above a file or directory, if any. */
function nearestPackageName(target: string): string | undefined {
    let dir = path.dirname(target);
    while (true) {
        const manifest = path.join(dir, 'package.json');
        if (fs.existsSync(manifest)) {
            try {
                const parsed = JSON.parse(fs.readFileSync(manifest, 'utf8')) as { name?: unknown };
                return typeof parsed.name === 'string' ? parsed.name : undefined;
            }
            catch {
                return undefined;
            }
        }
        const parent = path.dirname(dir);
        if (parent === dir) return undefined;
        dir = parent;
    }
}

/** True when `invoked` resolves to this module, following package-manager symlinks and junctions. */
function relationToEntry(invoked: string): 'main' | 'imported' | 'unresolved' {
    const self = fileURLToPath(import.meta.url);
    try {
        if (fs.realpathSync(invoked) === fs.realpathSync(self)) return 'main';
    }
    catch {
        // A dangling link or removed file still counts as a launch attempt when
        // it carries this entry's name.
    }
    if (path.basename(invoked) !== path.basename(self)) return 'imported';
    return nearestPackageName(invoked) === nearestPackageName(self) ? 'unresolved' : 'imported';
}

const entry = process.argv[1];
if (entry !== undefined) {
    const relation = relationToEntry(entry);
    if (relation === 'main') {
        process.exitCode = await cli.parse(process.argv);
    }
    else if (relation === 'unresolved') {
        console.error(`[open-ssl] cannot resolve entry "${entry}" to "${fileURLToPath(import.meta.url)}"`);
        process.exitCode = 1;
    }
}
