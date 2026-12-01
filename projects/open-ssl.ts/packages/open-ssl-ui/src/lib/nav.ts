/** Route helpers for the OpenSSL console shell (file routes from `src/pages`). */

export function routeIdFromPath(pathname: string): string {
    const path = String(pathname || "/").replace(/\/+$/, "") || "/";
    if (path === "/") return "overview";
    return path.replace(/^\//, "").split("/")[0];
}

export function currentRouteId(): string {
    if (typeof window === "undefined") return "overview";
    return routeIdFromPath(window.location.pathname);
}

const listeners = new Set<(id: string) => void>();

/** Pages announce their route on mount so the retained shell can highlight it. */
export function announceRoute(id: string): void {
    for (const listener of listeners) listener(id);
}

export function onRouteChange(listener: (id: string) => void): () => void {
    listeners.add(listener);
    return () => listeners.delete(listener);
}

/** Client-side navigation; the VMZ runtime turns `popstate` into a page transition. */
export function navigateTo(path: string): void {
    if (typeof window === "undefined") return;
    window.history.pushState({}, "", path);
    window.dispatchEvent(new PopStateEvent("popstate"));
}

/**
 * Make VMZ's client navigation work under the WebView2 virtual host.
 *
 * The runtime fetches `location.pathname` for the next page. The host serves
 * real files only, so a bare route path aborts. Retry as `<route>/index.html`,
 * which is what the static build emits.
 */
export function installNavFetchShim(): void {
    if (typeof window === "undefined") return;
    const w = window as any;
    if (w.__vmzNavShimArmed) return;
    w.__vmzNavShimArmed = true;
    const native = globalThis.fetch.bind(globalThis);
    const wrapper = async (input: any, init: any) => {
        const url = typeof input === "string" ? input : (input && input.url) || String(input);
        try {
            return await native(url, init);
        } catch (error) {
            let path = url;
            try {
                path = new URL(url, window.location.href).pathname;
            } catch {
                throw error;
            }
            if (/\.\w+$/.test(path)) throw error;
            return native((path.replace(/\/+$/, "") || "") + "/index.html", init);
        }
    };
    const apply = (setter: any) => {
        if (typeof setter !== "function") return;
        setter(wrapper);
        w.__vmzNavShimApplied = true;
    };
    if (typeof w.__vmzClientNavSetFetch === "function") {
        apply(w.__vmzClientNavSetFetch);
        return;
    }
    let stored: any = undefined;
    Object.defineProperty(w, "__vmzClientNavSetFetch", {
        configurable: false,
        enumerable: true,
        get() {
            return stored;
        },
        set(fn: any) {
            stored = fn;
            apply(fn);
        },
    });
}
