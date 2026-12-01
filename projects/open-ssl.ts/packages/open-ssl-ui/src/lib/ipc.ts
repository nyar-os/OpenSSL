/**
 * Host IPC bridge for the OpenSSL WebView.
 *
 * The host injects `chrome.webview` (or `webkit.messageHandlers.wae`). One
 * global listener fans replies out, and `request` correlates each reply with a
 * fresh `rid` echoed by the Rust host, so concurrent page calls never cross-talk.
 */

type Reply = Record<string, any>;
type ReplyHandler = (data: Reply) => void;

const handlers: ReplyHandler[] = [];
const pending = new Map<string, (data: Reply) => void>();
let installed = false;
let sequence = 0;

function nextRid(): string {
    sequence += 1;
    return `${Date.now().toString(36)}.${sequence.toString(36)}`;
}

function dispatch(raw: any): void {
    let data = raw;
    if (typeof data === "string") {
        try {
            data = JSON.parse(data);
        } catch {
            return;
        }
    }
    if (!data || typeof data !== "object") return;
    const rid = (data as Reply).rid;
    if (typeof rid === "string") {
        const resolve = pending.get(rid);
        if (resolve) {
            pending.delete(rid);
            resolve(data as Reply);
            return;
        }
    }
    for (const handler of handlers.slice()) {
        try {
            handler(data as Reply);
        } catch {
            // A broken page must not stop other listeners.
        }
    }
}

export function ensureBridge(): void {
    if (installed) return;
    installed = true;
    if (typeof window === "undefined") return;
    const bridge = (globalThis as any).chrome?.webview;
    if (bridge && typeof bridge.addEventListener === "function") {
        bridge.addEventListener("message", (event: any) => dispatch(event && "data" in event ? event.data : event));
    }
    (globalThis as any).__waeReceive = (text: string) => {
        try {
            dispatch(JSON.parse(text));
        } catch {
            // Ignore malformed host messages.
        }
    };
}

export function send(message: Record<string, any>): boolean {
    ensureBridge();
    const payload = JSON.stringify(message);
    const win = (globalThis as any).chrome?.webview;
    if (win && typeof win.postMessage === "function") {
        win.postMessage(payload);
        return true;
    }
    const webkit = (globalThis as any).webkit?.messageHandlers;
    if (webkit && webkit.wae && typeof webkit.wae.postMessage === "function") {
        webkit.wae.postMessage(payload);
        return true;
    }
    return false;
}

export function listen(handler: ReplyHandler): () => void {
    ensureBridge();
    handlers.push(handler);
    return () => {
        const index = handlers.indexOf(handler);
        if (index >= 0) handlers.splice(index, 1);
    };
}

/** Send one request and await the reply correlated by a fresh `rid`. */
export function request(type: string, payload: Record<string, any> = {}, timeoutMs = 0): Promise<Reply> {
    ensureBridge();
    const rid = nextRid();
    return new Promise<Reply>((resolve, reject) => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        if (timeoutMs > 0) {
            timer = setTimeout(() => {
                pending.delete(rid);
                reject(new Error(`${type} timed out`));
            }, timeoutMs);
        }
        pending.set(rid, (data) => {
            if (timer) clearTimeout(timer);
            resolve(data);
        });
        if (!send({ type, rid, ...payload })) {
            pending.delete(rid);
            if (timer) clearTimeout(timer);
            reject(new Error("ipc unavailable"));
        }
    });
}

export function errorText(data: Reply): string {
    const failure = data.error;
    if (typeof failure === "string") return failure;
    return String((failure && failure.message) || "unknown error");
}

/** Call the host, unwrap `data`, and turn a failed envelope into an Error. */
export async function call<T = any>(type: string, payload: Record<string, any> = {}, timeoutMs = 0): Promise<T> {
    const reply = await request(type, payload, timeoutMs);
    if (reply.ok !== true) throw new Error(errorText(reply));
    return reply.data as T;
}
